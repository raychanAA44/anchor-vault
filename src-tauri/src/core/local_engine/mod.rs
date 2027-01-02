//! 底部 IDE 控制台「本地工具」与 0 LLM 规则引擎。
//!
//! 全部能力只读/只写本地 SQLCipher 与冷块：
//! * `/audit` 六维穿透体检；`/risk` 风险传导链；`/history` 七表寻迹；
//! * `/mail-scan` 仅写 `staging_proposals`；`/ip` 纯本地 IP/代理体检；
//! * 指令台降级链：本地规则 → 模板兜底 → 人工澄清 → 拒绝；
//! * Ollama 探活永远只碰 `127.0.0.1`，且总预算 `<= 500ms`。

pub mod airlock;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use rusqlite::{params, Connection};
use serde_json::Value;

use crate::core::entities::{EntityAttributes, EntityType, ProxyStatus, RiskStatus};
use crate::core::risk;
use crate::ipc::{
    ConsoleActionKind, ConsoleDegradeTier, ConsoleDiffItem, ConsoleRunRequest, ConsoleRunResponse,
    DiscoverUnmanagedMailRequest, LocalToolFinding, LocalToolKind, LocalToolRequest,
    LocalToolResponse, LocalToolSeverity, OllamaProbeStatus, PreflightScoreRequest,
    RiskSeverityTier,
};
use crate::mail::ingest;
use crate::ollama;
use crate::runtime::VaultSession;

const DAY_MS: i64 = 86_400_000;
const IDLE_DAYS: i64 = 60;
const ROTATION_DAYS: i64 = 180;
const NEW_ACCOUNT_DAYS: i64 = 14;

// ---------------------------------------------------------------------------
// 快照与通用辅助
// ---------------------------------------------------------------------------

struct EntitySnapshot {
    id: String,
    entity_type: EntityType,
    display_name: String,
    status: RiskStatus,
    group_ids: Vec<String>,
    attributes: EntityAttributes,
    created_at: i64,
    updated_at: i64,
    archived_at: Option<i64>,
}

struct GroupInfo {
    name: String,
}

struct MailChannelRow {
    id: String,
    mailbox_entity_id: String,
    protocol: String,
    host: Option<String>,
    proxy_node_id: Option<String>,
}

struct IpSnapshotRow {
    id: String,
    exact_ip: String,
    cidr: String,
    risk_score: i64,
    proxy_node_id: Option<String>,
    bound_platform_ids: Vec<String>,
    captured_at: i64,
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_entity_type(value: &str) -> Result<EntityType, crate::ipc::IpcError> {
    serde_json::from_value(Value::String(value.to_string()))
        .map_err(|err| crate::ipc::IpcError::storage(format!("entity_type 非法: {err}")))
}

fn parse_risk_status(value: &str) -> Result<RiskStatus, crate::ipc::IpcError> {
    serde_json::from_value(Value::String(value.to_string()))
        .map_err(|err| crate::ipc::IpcError::storage(format!("risk status 非法: {err}")))
}

fn load_entities(conn: &Connection) -> Result<Vec<EntitySnapshot>, crate::ipc::IpcError> {
    let mut memberships: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT entity_id, group_id FROM entity_groups ORDER BY group_id;")
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (entity_id, group_id) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            memberships.entry(entity_id).or_default().push(group_id);
        }
    }

    let mut stmt = conn
        .prepare(
            "SELECT id, entity_type, display_name, status, attributes_json, \
             created_at, updated_at, archived_at FROM entities ORDER BY created_at ASC;",
        )
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;

    let mut entities = Vec::new();
    for row in rows {
        let (id, entity_type, display_name, status, attributes_json, created_at, updated_at, archived_at) =
            row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let attributes: EntityAttributes = serde_json::from_str(&attributes_json)
            .map_err(|err| crate::ipc::IpcError::storage(format!("实体属性 JSON 非法: {err}")))?;
        entities.push(EntitySnapshot {
            group_ids: memberships.remove(&id).unwrap_or_default(),
            id,
            entity_type: parse_entity_type(&entity_type)?,
            display_name,
            status: parse_risk_status(&status)?,
            attributes,
            created_at,
            updated_at,
            archived_at,
        });
    }
    Ok(entities)
}

fn load_groups(conn: &Connection) -> Result<HashMap<String, GroupInfo>, crate::ipc::IpcError> {
    let mut stmt = conn
        .prepare("SELECT id, name FROM groups;")
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                GroupInfo {
                    name: row.get::<_, String>(1)?,
                },
            ))
        })
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let mut groups = HashMap::new();
    for row in rows {
        let (id, info) = row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        groups.insert(id, info);
    }
    Ok(groups)
}

fn load_mail_channels(conn: &Connection) -> Result<Vec<MailChannelRow>, crate::ipc::IpcError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, mailbox_entity_id, protocol, host, proxy_node_id \
             FROM mail_channels ORDER BY created_at ASC;",
        )
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(MailChannelRow {
                id: row.get(0)?,
                mailbox_entity_id: row.get(1)?,
                protocol: row.get(2)?,
                host: row.get(3)?,
                proxy_node_id: row.get(4)?,
            })
        })
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))
}

fn load_ip_snapshots(conn: &Connection) -> Result<Vec<IpSnapshotRow>, crate::ipc::IpcError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, exact_ip, cidr, risk_score, proxy_node_id, \
             bound_platform_ids_json, captured_at FROM ip_snapshots \
             ORDER BY captured_at DESC LIMIT 500;",
        )
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, exact_ip, cidr, risk_score, proxy_node_id, bound_json, captured_at) =
            row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let bound_platform_ids: Vec<String> = serde_json::from_str(&bound_json).unwrap_or_default();
        out.push(IpSnapshotRow {
            id,
            exact_ip,
            cidr,
            risk_score,
            proxy_node_id,
            bound_platform_ids,
            captured_at,
        });
    }
    Ok(out)
}

fn make_finding(
    dimension: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    severity: LocalToolSeverity,
    entity: Option<&EntitySnapshot>,
    jump_page: Option<&str>,
) -> LocalToolFinding {
    LocalToolFinding {
        dimension: dimension.to_string(),
        title: title.into(),
        detail: detail.into(),
        severity,
        entity_id: entity.map(|entity| entity.id.clone()),
        entity_type: entity.map(|entity| entity.entity_type.clone()),
        jump_page: jump_page.map(str::to_string),
    }
}

fn mask_email(address: &str) -> String {
    let trimmed = address.trim();
    match trimmed.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().unwrap_or('*');
            format!("{first}***@{domain}")
        }
        None => trimmed.chars().take(2).collect(),
    }
}

fn mask_ip(ip: &str) -> String {
    if let Some((head, _)) = ip.rsplit_once('.') {
        format!("{head}.x")
    } else {
        "••••".to_string()
    }
}

fn redact_digits(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut run = String::new();
    let flush = |run: &mut String, output: &mut String| {
        if run.chars().filter(|ch| ch.is_ascii_digit()).count() >= 4 {
            output.push_str("••••");
        } else {
            output.push_str(run);
        }
        run.clear();
    };
    for ch in input.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            flush(&mut run, &mut output);
            output.push(ch);
        }
    }
    flush(&mut run, &mut output);
    output
}

fn redact_history_text(input: &str) -> String {
    let masked = mask_email(input);
    redact_digits(&masked).chars().take(240).collect()
}

fn history_field_value(field_path: &str, value: Option<&str>) -> String {
    match value {
        None => "—".to_string(),
        Some(_) if slot_key_is_sensitive(field_path) => "[REDACTED]".to_string(),
        Some(value) => redact_history_text(value),
    }
}

fn address_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::Address(address) = attributes else {
        return None;
    };
    if let Some(fingerprint) = address.fingerprint.as_deref().filter(|v| !v.trim().is_empty()) {
        return Some(format!("fp:{fingerprint}"));
    }
    Some(format!(
        "postal:{}:{}",
        address.country_code.trim().to_uppercase(),
        address.postal_code.trim().to_uppercase()
    ))
}

fn card_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::Card(card) = attributes else {
        return None;
    };
    if let Some(reference) = &card.pan_ref {
        return Some(format!("pan:{}", reference.cold_blob_id));
    }
    Some(format!(
        "card:{}:{}:{:?}:{:?}",
        card.last4, card.expiry_month.unwrap_or(0), card.expiry_year, card.brand
    ))
}

fn phone_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::Phone(phone) = attributes else {
        return None;
    };
    let digits: String = format!("{}{}", phone.country_code, phone.number_digits)
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .collect();
    (!digits.is_empty()).then_some(format!("phone:{digits}"))
}

fn email_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::Email(email) = attributes else {
        return None;
    };
    Some(format!("email:{}", email.address.trim().to_lowercase()))
}

fn ssh_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::SshKey(key) = attributes else {
        return None;
    };
    Some(format!("ssh:{}", key.fingerprint.trim().to_lowercase()))
}

fn container_key(attributes: &EntityAttributes) -> Option<String> {
    let EntityAttributes::BrowserContainer(container) = attributes else {
        return None;
    };
    container
        .fingerprint_hash
        .as_deref()
        .map(|value| format!("container:{}", value.trim().to_lowercase()))
        .or_else(|| Some(format!("container:{}", container.label.trim().to_lowercase())))
}

fn entity_risk_keys(entity: &EntitySnapshot) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if let Some(key) = address_key(&entity.attributes) {
        keys.insert(key);
    }
    if let Some(key) = card_key(&entity.attributes) {
        keys.insert(key);
    }
    if let Some(key) = phone_key(&entity.attributes) {
        keys.insert(key);
    }
    if let Some(key) = email_key(&entity.attributes) {
        keys.insert(key);
    }
    if let Some(key) = ssh_key(&entity.attributes) {
        keys.insert(key);
    }
    if let Some(key) = container_key(&entity.attributes) {
        keys.insert(key);
    }
    keys
}

fn implicit_keys(entity: &EntitySnapshot) -> Vec<(String, String)> {
    let mut keys = Vec::new();
    match &entity.attributes {
        EntityAttributes::Email(email) => {
            if let Some(recovery) = email.recovery_email.as_deref() {
                keys.push((
                    "恢复邮箱".to_string(),
                    recovery.trim().to_lowercase(),
                ));
            }
            if let Some(recovery) = email.recovery_phone.as_deref() {
                let digits: String = recovery.chars().filter(|ch| ch.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    keys.push(("恢复手机".to_string(), digits));
                }
            }
        }
        EntityAttributes::SshKey(ssh) => {
            keys.push((
                "SSH 公钥指纹".to_string(),
                ssh.fingerprint.trim().to_lowercase(),
            ));
        }
        EntityAttributes::BrowserContainer(container) => {
            let value = container
                .fingerprint_hash
                .clone()
                .unwrap_or_else(|| container.label.trim().to_lowercase());
            keys.push(("浏览器容器".to_string(), value));
        }
        _ => {}
    }
    keys
}

fn is_loopback_host(host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let normalized = host
        .trim()
        .trim_matches(|ch| ch == '[' || ch == ']')
        .to_ascii_lowercase();
    normalized == "localhost" || normalized == "127.0.0.1" || normalized.starts_with("127.")
}

fn normalize_cidr(exact_ip: &str, cidr: &str) -> String {
    use std::net::IpAddr;
    if let Ok(ip) = exact_ip.trim().parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let prefix = (bits >> 80) as u64;
                format!("v6:{prefix:012x}/48")
            }
        };
    }
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn proxy_entity_is_valid(entities: &[EntitySnapshot], proxy_id: &str) -> bool {
    entities.iter().any(|entity| {
        entity.id == proxy_id && matches!(entity.entity_type, EntityType::ProxyNode)
    })
}

fn credential_flags(attributes: &EntityAttributes) -> (bool, bool, bool) {
    match attributes {
        EntityAttributes::PlatformAccount(platform) => (
            platform.password_ref.is_some(),
            platform.totp_secret_ref.is_some(),
            false,
        ),
        EntityAttributes::CloudAccount(cloud) => (cloud.root_credential_ref.is_some(), false, false),
        EntityAttributes::Email(email) => (false, email.totp_secret_ref.is_some(), false),
        EntityAttributes::SshKey(ssh) => (false, false, ssh.private_key_ref.is_some()),
        _ => (false, false, false),
    }
}

fn credential_rotation_findings(
    conn: &Connection,
    entities: &[EntitySnapshot],
    now: i64,
) -> Result<Vec<LocalToolFinding>, crate::ipc::IpcError> {
    #[derive(Default)]
    struct LastChange {
        password: Option<i64>,
        totp: Option<i64>,
        private_key: Option<i64>,
    }
    let mut changes: HashMap<String, LastChange> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT entity_id, field_path, MAX(changed_at) FROM field_history GROUP BY entity_id, field_path;")
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (entity_id, field_path, changed_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            let lower = field_path.to_ascii_lowercase();
            let entry = changes.entry(entity_id).or_default();
            if lower.contains("password") {
                entry.password = entry.password.max(Some(changed_at));
            } else if lower.contains("totp") {
                entry.totp = entry.totp.max(Some(changed_at));
            } else if lower.contains("private_key") || lower.contains("ssh") {
                entry.private_key = entry.private_key.max(Some(changed_at));
            }
        }
    }

    let mut findings = Vec::new();
    for entity in entities {
        if entity.archived_at.is_some() || entity.status == RiskStatus::Archived {
            continue;
        }
        let (has_password, has_totp, has_private_key) = credential_flags(&entity.attributes);
        let last = changes.get(&entity.id);
        let threshold = now - ROTATION_DAYS * DAY_MS;
        if has_password {
            let last_change = last
                .and_then(|entry| entry.password)
                .unwrap_or(entity.created_at);
            if last_change < threshold {
                findings.push(make_finding(
                    "dim_5_credential_rotation",
                    "密码超过 180 天未轮换",
                    format!(
                        "{} 的密码最近一次更新早于 180 天，建议立即轮换",
                        entity.display_name
                    ),
                    LocalToolSeverity::Warn,
                    Some(entity),
                    Some("vault"),
                ));
            }
        }
        if has_totp {
            let last_change = last.and_then(|entry| entry.totp).unwrap_or(entity.created_at);
            if last_change < threshold {
                findings.push(make_finding(
                    "dim_5_credential_rotation",
                    "TOTP 超过 180 天未轮换",
                    format!("{} 的动态口令密钥超过 180 天未更新", entity.display_name),
                    LocalToolSeverity::Warn,
                    Some(entity),
                    Some("vault"),
                ));
            }
        }
        if has_private_key {
            let last_change = last
                .and_then(|entry| entry.private_key)
                .unwrap_or(entity.created_at);
            if last_change < threshold {
                findings.push(make_finding(
                    "dim_5_credential_rotation",
                    "私钥超过 180 天未轮换",
                    format!("{} 的 SSH 私钥超过 180 天未更新", entity.display_name),
                    LocalToolSeverity::Warn,
                    Some(entity),
                    Some("vault"),
                ));
            }
        }
        if matches!(entity.entity_type, EntityType::PlatformAccount) {
            let registered_at = match &entity.attributes {
                EntityAttributes::PlatformAccount(platform) => platform
                    .registered_at
                    .or(Some(entity.created_at)),
                _ => Some(entity.created_at),
            };
            if registered_at.is_some_and(|value| now - value <= NEW_ACCOUNT_DAYS * DAY_MS) {
                findings.push(make_finding(
                    "dim_5_credential_rotation",
                    "新户 14 天观察期",
                    format!(
                        "{} 注册未满 14 天，登录与取用前请确认代理/容器/Passkey 状态",
                        entity.display_name
                    ),
                    LocalToolSeverity::Warn,
                    Some(entity),
                    Some("vault"),
                ));
            }
        }
    }
    Ok(findings)
}

// ---------------------------------------------------------------------------
// /audit
// ---------------------------------------------------------------------------

fn audit_findings(
    session: &VaultSession,
    now: i64,
) -> Result<Vec<LocalToolFinding>, crate::ipc::IpcError> {
    let entities = load_entities(session.db.conn())?;
    let groups = load_groups(session.db.conn())?;
    let channels = load_mail_channels(session.db.conn())?;
    let snapshots = load_ip_snapshots(session.db.conn())?;
    let mut findings = Vec::new();

    // 维度 1：地址指纹/邮编高密复用 + 封禁风险源复用。
    let mut address_groups: BTreeMap<String, Vec<&EntitySnapshot>> = BTreeMap::new();
    for entity in &entities {
        if let Some(key) = address_key(&entity.attributes) {
            address_groups.entry(key).or_default().push(entity);
        }
    }
    let mut dim1_hits = 0usize;
    for (key, members) in &address_groups {
        let groups_of: BTreeSet<&str> = members
            .iter()
            .flat_map(|entity| entity.group_ids.iter().map(String::as_str))
            .collect();
        if members.len() >= 2 && (groups_of.len() > 1 || members.len() >= 3) {
            dim1_hits += 1;
            let first = members[0];
            findings.push(make_finding(
                "dim_1_address_fingerprint",
                "地址指纹/邮编高密复用",
                format!(
                    "{} 个实体共享地址标识 {}，涉及分组 {:?}",
                    members.len(),
                    key,
                    groups_of
                ),
                LocalToolSeverity::Warn,
                Some(first),
                Some("vault"),
            ));
        }
    }
    let banned_keys: BTreeMap<String, &EntitySnapshot> = entities
        .iter()
        .filter(|entity| {
            matches!(entity.status, RiskStatus::Banned | RiskStatus::RiskHold)
        })
        .flat_map(|source| {
            entity_risk_keys(source)
                .into_iter()
                .map(move |key| (key, source))
        })
        .collect();
    for entity in &entities {
        if entity.archived_at.is_some()
            || matches!(entity.status, RiskStatus::Banned | RiskStatus::RiskHold | RiskStatus::Archived)
        {
            continue;
        }
        for key in entity_risk_keys(entity) {
            if let Some(source) = banned_keys.get(&key) {
                if source.id == entity.id {
                    continue;
                }
                dim1_hits += 1;
                findings.push(make_finding(
                    "dim_1_address_fingerprint",
                    "封禁/风险源资产被复用",
                    format!(
                        "封禁/风险源资产复用：{} 与风险源 {} 共享 {}（{}）",
                        entity.display_name, source.display_name, key, source.id
                    ),
                    LocalToolSeverity::Err,
                    Some(entity),
                    Some("graph"),
                ));
            }
        }
    }
    if dim1_hits == 0 {
        findings.push(make_finding(
            "dim_1_address_fingerprint",
            "地址与封禁源复用",
            "未发现地址指纹/邮编高密复用或封禁源资产复用",
            LocalToolSeverity::Ok,
            None,
            Some("vault"),
        ));
    }

    // 维度 2：跨组隐性关联。
    let mut implicit: BTreeMap<(String, String), Vec<&EntitySnapshot>> = BTreeMap::new();
    for entity in &entities {
        for (kind, value) in implicit_keys(entity) {
            implicit
                .entry((kind, value))
                .or_default()
                .push(entity);
        }
    }
    let mut dim2_hits = 0usize;
    for ((kind, value), members) in &implicit {
        let groups_of: BTreeSet<&str> = members
            .iter()
            .flat_map(|entity| entity.group_ids.iter().map(String::as_str))
            .collect();
        if groups_of.len() > 1 {
            dim2_hits += 1;
            findings.push(make_finding(
                "dim_2_implicit_link",
                "跨隔离组隐性关联",
                format!(
                    "{} {} 被 {} 个分组共享（{:?}）",
                    kind,
                    value,
                    groups_of.len(),
                    groups_of
                ),
                LocalToolSeverity::Warn,
                Some(members[0]),
                Some("graph"),
            ));
        }
    }
    let mut container_platforms: BTreeMap<String, Vec<&EntitySnapshot>> = BTreeMap::new();
    for entity in &entities {
        if let EntityAttributes::PlatformAccount(platform) = &entity.attributes {
            if let Some(container_id) = platform.container_id.as_deref() {
                container_platforms
                    .entry(container_id.to_string())
                    .or_default()
                    .push(entity);
            }
        }
    }
    for (container_id, members) in &container_platforms {
        let groups_of: BTreeSet<&str> = members
            .iter()
            .flat_map(|entity| entity.group_ids.iter().map(String::as_str))
            .collect();
        if groups_of.len() > 1 {
            dim2_hits += 1;
            findings.push(make_finding(
                "dim_2_implicit_link",
                "浏览器容器跨组复用",
                format!(
                    "平台账号跨 {} 个分组共享浏览器容器 {}（{:?}）",
                    groups_of.len(),
                    container_id,
                    groups_of
                ),
                LocalToolSeverity::Warn,
                Some(members[0]),
                Some("graph"),
            ));
        }
    }
    // 复用确定性风险传导引擎，覆盖 edges 表上的直接传导链。
    for source in entities.iter().filter(|entity| {
        matches!(entity.status, RiskStatus::Banned | RiskStatus::RiskHold)
    }) {
        let Ok(report) = risk::compute_risk_propagation(&session.db, &source.id) else {
            continue;
        };
        for affected_id in report.affected_entity_ids.iter().take(8) {
            let Some(affected) = entities.iter().find(|entity| &entity.id == affected_id) else {
                continue;
            };
            dim2_hits += 1;
            findings.push(make_finding(
                "dim_2_implicit_link",
                "风险传导波及",
                format!(
                    "风险源 {}（{}）通过风险传导污染 {}",
                    source.display_name, source.id, affected.display_name
                ),
                LocalToolSeverity::Err,
                Some(affected),
                Some("graph"),
            ));
        }
    }
    if dim2_hits == 0 {
        findings.push(make_finding(
            "dim_2_implicit_link",
            "隐性关联审计",
            "未发现跨组恢复邮箱/手机/SSH 指纹/浏览器容器复用",
            LocalToolSeverity::Ok,
            None,
            Some("graph"),
        ));
    }

    // 维度 3：跨组硬冲突（银行卡 / CIDR / 邮箱代理）。
    let mut dim3_hits = 0usize;
    let mut card_groups: BTreeMap<String, Vec<&EntitySnapshot>> = BTreeMap::new();
    for entity in &entities {
        if let Some(key) = card_key(&entity.attributes) {
            card_groups.entry(key).or_default().push(entity);
        }
    }
    for (key, members) in &card_groups {
        let groups_of: BTreeSet<&str> = members
            .iter()
            .flat_map(|entity| entity.group_ids.iter().map(String::as_str))
            .collect();
        if groups_of.len() > 1 {
            dim3_hits += 1;
            findings.push(make_finding(
                "dim_3_cross_group_conflict",
                "银行卡跨组复用硬冲突",
                format!(
                    "银行卡 {} 在 {} 个分组间复用（{:?}）",
                    key,
                    groups_of.len(),
                    groups_of
                ),
                LocalToolSeverity::Err,
                Some(members[0]),
                Some("graph"),
            ));
        }
    }

    let mut cidr_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for snapshot in &snapshots {
        let key = normalize_cidr(&snapshot.exact_ip, &snapshot.cidr);
        let mut group_hits = 0usize;
        for platform_id in &snapshot.bound_platform_ids {
            if let Some(entity) = entities.iter().find(|entity| &entity.id == platform_id) {
                cidr_groups
                    .entry(key.clone())
                    .or_default()
                    .extend(entity.group_ids.iter().cloned());
                group_hits += 1;
            }
        }
        if group_hits == 0 {
            if let Some(proxy_id) = snapshot.proxy_node_id.as_deref() {
                if let Some(proxy) = entities.iter().find(|entity| entity.id == proxy_id) {
                    cidr_groups
                        .entry(key)
                        .or_default()
                        .extend(proxy.group_ids.iter().cloned());
                }
            }
        }
    }
    for (cidr, groups_of) in &cidr_groups {
        if groups_of.len() > 1 {
            dim3_hits += 1;
            findings.push(make_finding(
                "dim_3_cross_group_conflict",
                "IP 网段跨组复用硬冲突",
                format!(
                    "{} 被 {} 个分组复用（{:?}）",
                    cidr,
                    groups_of.len(),
                    groups_of
                ),
                LocalToolSeverity::Err,
                None,
                Some("graph"),
            ));
        }
    }

    for channel in &channels {
        let missing_required_proxy = channel.proxy_node_id.is_none()
            && channel.protocol != "eml_import"
            && !is_loopback_host(channel.host.as_deref());
        let invalid_proxy = channel
            .proxy_node_id
            .as_deref()
            .is_some_and(|proxy_id| !proxy_entity_is_valid(&entities, proxy_id));
        if missing_required_proxy || invalid_proxy {
            dim3_hits += 1;
            let mailbox = entities
                .iter()
                .find(|entity| entity.id == channel.mailbox_entity_id);
            findings.push(make_finding(
                "dim_3_cross_group_conflict",
                "邮箱通道缺少独立代理绑定",
                format!(
                    "邮箱通道 {}（{}）必须绑定独立 proxy_node_id，当前 {}",
                    channel.id,
                    channel.protocol,
                    if invalid_proxy {
                        "代理实体不存在"
                    } else {
                        "未绑定代理"
                    }
                ),
                LocalToolSeverity::Err,
                mailbox,
                Some("mail"),
            ));
        }
    }
    if dim3_hits == 0 {
        findings.push(make_finding(
            "dim_3_cross_group_conflict",
            "跨组硬冲突",
            "未发现银行卡、/24 或 /48 网段与邮箱代理的跨组硬冲突",
            LocalToolSeverity::Ok,
            None,
            Some("graph"),
        ));
    }

    // 维度 4：>60 天零取用高敏资产。
    let mut idle_hits = 0usize;
    for entity in &entities {
        if entity.archived_at.is_some() || entity.status == RiskStatus::Archived {
            continue;
        }
        if !matches!(
            entity.entity_type,
            EntityType::Identity
                | EntityType::Card
                | EntityType::Email
                | EntityType::Phone
                | EntityType::SshKey
                | EntityType::CloudAccount
                | EntityType::PlatformAccount
        ) {
            continue;
        }
        let last_used: Option<i64> = session
            .db
            .conn()
            .query_row(
                "SELECT COALESCE((SELECT MAX(occurred_at) FROM usage_events WHERE target_entity_id = ?1), ?2, ?3);",
                params![entity.id, entity.updated_at, entity.created_at],
                |row| row.get(0),
            )
            .ok();
        if last_used.is_some_and(|value| now - value > IDLE_DAYS * DAY_MS) {
            idle_hits += 1;
            findings.push(make_finding(
                "dim_4_idle_asset",
                "高敏资产超过 60 天零取用",
                format!(
                    "{} 已超过 60 天未被取用，建议复核或归档",
                    entity.display_name
                ),
                LocalToolSeverity::Warn,
                Some(entity),
                Some("vault"),
            ));
        }
    }
    if idle_hits == 0 {
        findings.push(make_finding(
            "dim_4_idle_asset",
            "长期闲置风险",
            "未发现超过 60 天零取用的高敏资产",
            LocalToolSeverity::Ok,
            None,
            Some("vault"),
        ));
    }

    // 维度 5：180 天未轮换 + 14 天新户观察。
    let rotation = credential_rotation_findings(session.db.conn(), &entities, now)?;
    let dim5_hits = rotation.len();
    findings.extend(rotation);
    if dim5_hits == 0 {
        findings.push(make_finding(
            "dim_5_credential_rotation",
            "凭据轮换与新户观察",
            "未发现超过 180 天未轮换凭据或 14 天新户观察名单",
            LocalToolSeverity::Ok,
            None,
            Some("vault"),
        ));
    }

    // 维度 7：机器凭据（NHI）权限漂移、过期/临期、60 天僵尸与孤儿巡检（jump_page 严守 4 主导航 "vault"）。
    let nhi_items = crate::core::nhi::audit_nhi_for_local_engine(session.db.conn(), now)?;
    if nhi_items.is_empty() {
        findings.push(make_finding(
            "dim_7_nhi_governance",
            "机器凭据（NHI）巡检",
            "未发现机器凭据权限漂移、超期/临期、60 天僵尸闲置或孤儿无归属风险",
            LocalToolSeverity::Ok,
            None,
            Some("vault"),
        ));
    } else {
        for (title, detail, sev_str, owner_id) in nhi_items {
            let sev = if sev_str == "Err" {
                LocalToolSeverity::Err
            } else {
                LocalToolSeverity::Warn
            };
            let owner_entity = owner_id
                .as_deref()
                .and_then(|eid| entities.iter().find(|e| e.id == eid));
            findings.push(make_finding(
                "dim_7_nhi_governance",
                title,
                detail,
                sev,
                owner_entity,
                Some("vault"),
            ));
        }
    }

    let err_count = findings
        .iter()
        .filter(|finding| finding.severity == LocalToolSeverity::Err)
        .count();
    let warn_count = findings
        .iter()
        .filter(|finding| finding.severity == LocalToolSeverity::Warn)
        .count();
    findings.push(make_finding(
        "dim_6_structured_output",
        "结构化体检结果",
        format!(
            "共 {} 条发现：Err {} / Warn {} / Ok {}；分组 {} 个",
            findings.len(),
            err_count,
            warn_count,
            findings.len() - err_count - warn_count,
            groups.len()
        ),
        LocalToolSeverity::Ok,
        None,
        None,
    ));

    Ok(findings)
}

// ---------------------------------------------------------------------------
// /risk
// ---------------------------------------------------------------------------

fn find_entity<'a>(
    entities: &'a [EntitySnapshot],
    argument: Option<&str>,
) -> Result<&'a EntitySnapshot, crate::ipc::IpcError> {
    let argument = argument.unwrap_or("").trim();
    if argument.is_empty() {
        if let Some(entity) = entities.iter().find(|entity| {
            entity.archived_at.is_none()
                && matches!(entity.status, RiskStatus::Banned | RiskStatus::RiskHold)
        }) {
            return Ok(entity);
        }
        return entities
            .iter()
            .find(|entity| entity.archived_at.is_none())
            .ok_or_else(|| crate::ipc::IpcError::not_found("本地库暂无实体"));
    }
    if let Some(entity) = entities.iter().find(|entity| entity.id == argument) {
        return Ok(entity);
    }
    let needle = argument.to_lowercase();
    entities
        .iter()
        .find(|entity| entity.display_name.to_lowercase().contains(&needle))
        .ok_or_else(|| crate::ipc::IpcError::not_found(format!("未找到匹配实体: {argument}")))
}

fn risk_findings(
    session: &VaultSession,
    argument: Option<&str>,
) -> Result<(Vec<LocalToolFinding>, String, Vec<String>), crate::ipc::IpcError> {
    let entities = load_entities(session.db.conn())?;
    let target = find_entity(&entities, argument)?;
    let report = risk::compute_risk_propagation(&session.db, &target.id)?;
    let mut findings = Vec::new();
    let mut raw_lines = Vec::new();
    let severity = match report.tier {
        RiskSeverityTier::Ok => LocalToolSeverity::Ok,
        RiskSeverityTier::Warn => LocalToolSeverity::Warn,
        RiskSeverityTier::Err => LocalToolSeverity::Err,
    };
    findings.push(make_finding(
        "risk_summary",
        "风险传导总览",
        format!(
            "目标 {} 最高权重 {:.2}，隐性关联 {} 条，跨组冲突={}",
            target.display_name,
            report.max_weight,
            report.implicit_link_count,
            report.cross_group_conflict
        ),
        severity,
        Some(target),
        Some("graph"),
    ));
    raw_lines.push(format!(
        "RISK target={} tier={:?} weight={:.2}",
        target.id, report.tier, report.max_weight
    ));

    for source in &report.sources {
        let entity = entities.iter().find(|entity| entity.id == source.source_entity_id);
        findings.push(make_finding(
            "risk_source",
            "风险源传导链",
            format!(
                "来源 {}（权重 {:.2}）：{}",
                source.source_entity_id,
                source.weight,
                source.reason.clone().unwrap_or_else(|| "风险源".to_string())
            ),
            LocalToolSeverity::Err,
            entity,
            Some("graph"),
        ));
        raw_lines.push(format!(
            "SOURCE {} weight={:.2}",
            source.source_entity_id, source.weight
        ));
    }
    if report.cross_group_conflict {
        findings.push(make_finding(
            "risk_cross_group",
            "跨隔离组硬冲突",
            "目标实体与隔离分组存在共享资产或跨组边",
            LocalToolSeverity::Err,
            Some(target),
            Some("graph"),
        ));
    }
    if report.implicit_link_count > 0 {
        findings.push(make_finding(
            "risk_implicit_link",
            "隐性关联",
            format!(
                "发现 {} 条未纳入同一安全组的隐性关联",
                report.implicit_link_count
            ),
            LocalToolSeverity::Warn,
            Some(target),
            Some("graph"),
        ));
    }
    let mut stmt = session
        .db
        .conn()
        .prepare(
            "SELECT from_entity_id, to_entity_id FROM edges \
             WHERE from_entity_id = ?1 OR to_entity_id = ?1 ORDER BY id LIMIT 200;",
        )
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map(params![target.id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
    for row in rows {
        let (from, to) = row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let other_id = if from == target.id { to } else { from };
        if let Some(other) = entities.iter().find(|entity| entity.id == other_id) {
            findings.push(make_finding(
                "risk_neighbor",
                "直接关联实体",
                format!(
                    "{}（{}）与目标直接相连",
                    other.display_name, other.entity_type_label()
                ),
                LocalToolSeverity::Warn,
                Some(other),
                Some("vault"),
            ));
            raw_lines.push(format!("NEIGHBOR {} {}", other.id, other.display_name));
        }
    }
    let summary = format!(
        "风险追踪完成：{} 个风险源、{} 条隐性关联、{} 个受影响实体",
        report.sources.len(),
        report.implicit_link_count,
        report.affected_entity_ids.len()
    );
    Ok((findings, summary, raw_lines))
}

impl EntitySnapshot {
    fn entity_type_label(&self) -> &'static str {
        match self.entity_type {
            EntityType::Identity => "identity",
            EntityType::Address => "address",
            EntityType::Card => "card",
            EntityType::Phone => "phone",
            EntityType::Email => "email",
            EntityType::ProxyNode => "proxy_node",
            EntityType::BrowserContainer => "browser_container",
            EntityType::PlatformAccount => "platform_account",
            EntityType::CloudAccount => "cloud_account",
            EntityType::SshKey => "ssh_key",
        }
    }
}

// ---------------------------------------------------------------------------
// /history
// ---------------------------------------------------------------------------

fn history_findings(
    conn: &Connection,
    argument: Option<&str>,
) -> Result<(Vec<LocalToolFinding>, Vec<String>, usize), crate::ipc::IpcError> {
    let pattern = argument
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| format!("%{value}%"));
    let mut findings = Vec::new();
    let mut raw_lines = Vec::new();

    let mut push = |table: &str,
                    id: String,
                    detail: String,
                    entity_id: Option<String>,
                    entity_type: Option<EntityType>,
                    jump: &str| {
        findings.push(LocalToolFinding {
            dimension: format!("history_{table}"),
            title: table.to_string(),
            detail: detail.clone(),
            severity: LocalToolSeverity::Ok,
            entity_id,
            entity_type,
            jump_page: Some(jump.to_string()),
        });
        raw_lines.push(format!("{table} | {id} | {detail}"));
    };

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, entity_type, display_name, status FROM entities \
                 WHERE (?1 IS NULL OR lower(id) LIKE lower(?1) OR lower(display_name) LIKE lower(?1)) \
                 ORDER BY updated_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, entity_type, display_name, status) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            let kind = parse_entity_type(&entity_type)?;
            push(
                "entities",
                id.clone(),
                format!("{} / {}", redact_history_text(&display_name), status),
                Some(id),
                Some(kind),
                "vault",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, mailbox_entity_id, from_address, subject, received_at, event_class \
                 FROM mail_messages WHERE deleted_at IS NULL \
                   AND (?1 IS NULL OR lower(subject) LIKE lower(?1) \
                        OR lower(COALESCE(from_address, '')) LIKE lower(?1) \
                        OR lower(COALESCE(from_name, '')) LIKE lower(?1)) \
                 ORDER BY received_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, mailbox_entity_id, from, subject, received_at, event_class) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            push(
                "mail_messages",
                id,
                format!(
                    "{} @ {} [{}] received_at={}",
                    redact_history_text(&subject),
                    from.as_deref().map(mask_email).unwrap_or_else(|| "—".to_string()),
                    event_class,
                    received_at
                ),
                Some(mailbox_entity_id),
                Some(EntityType::Email),
                "mail",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, exact_ip, cidr, risk_score, captured_at FROM ip_snapshots \
                 WHERE (?1 IS NULL OR lower(cidr) LIKE lower(?1) OR exact_ip LIKE ?1) \
                 ORDER BY captured_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, exact_ip, cidr, risk_score, captured_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            push(
                "ip_snapshots",
                id,
                format!(
                    "{} / {} risk={} captured_at={}",
                    mask_ip(&exact_ip),
                    cidr,
                    risk_score,
                    captured_at
                ),
                None,
                None,
                "graph",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, entity_id, field_path, old_value_masked, new_value_masked, changed_at \
                 FROM field_history WHERE (?1 IS NULL OR lower(field_path) LIKE lower(?1) \
                    OR lower(COALESCE(old_value_masked, '')) LIKE lower(?1) \
                    OR lower(COALESCE(new_value_masked, '')) LIKE lower(?1)) \
                 ORDER BY changed_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, entity_id, field_path, old_masked, new_masked, changed_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            push(
                "field_history",
                id,
                format!(
                    "{}: {} → {} @ {}",
                    redact_history_text(&field_path),
                    history_field_value(&field_path, old_masked.as_deref()),
                    history_field_value(&field_path, new_masked.as_deref()),
                    changed_at
                ),
                Some(entity_id),
                None,
                "vault",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, platform_entity_id, ticket_no, status, summary, opened_at \
                 FROM appeal_logs WHERE (?1 IS NULL OR lower(COALESCE(ticket_no, '')) LIKE lower(?1) \
                    OR lower(COALESCE(summary, '')) LIKE lower(?1) \
                    OR lower(COALESCE(error_code, '')) LIKE lower(?1)) \
                 ORDER BY opened_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, platform_entity_id, ticket_no, status, summary, opened_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            push(
                "appeal_logs",
                id,
                format!(
                    "ticket={} status={} opened_at={} {}",
                    ticket_no
                        .as_deref()
                        .map(|value| redact_history_text(value))
                        .unwrap_or_else(|| "—".to_string()),
                    status,
                    opened_at,
                    summary
                        .as_deref()
                        .map(redact_history_text)
                        .unwrap_or_default()
                ),
                platform_entity_id,
                Some(EntityType::PlatformAccount),
                "register",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, target_platform_name, title, status, updated_at \
                 FROM registration_drafts \
                 WHERE (?1 IS NULL OR lower(title) LIKE lower(?1) \
                    OR lower(target_platform_name) LIKE lower(?1)) \
                 ORDER BY updated_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, platform, title, status, updated_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            push(
                "registration_drafts",
                id.clone(),
                format!(
                    "{} / {} / {} updated_at={}",
                    redact_history_text(&title),
                    redact_history_text(&platform),
                    status,
                    updated_at
                ),
                Some(id),
                Some(EntityType::PlatformAccount),
                "register",
            );
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, source, action, status, target_entity_id, diff_summary_json, created_at \
                 FROM staging_proposals \
                 WHERE (?1 IS NULL OR lower(COALESCE(diff_summary_json, '')) LIKE lower(?1) \
                    OR lower(COALESCE(target_entity_id, '')) LIKE lower(?1)) \
                 ORDER BY created_at DESC LIMIT 10;",
            )
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
        for row in rows {
            let (id, source, action, status, target_entity_id, diff_json, created_at) =
                row.map_err(|err| crate::ipc::IpcError::storage(err.to_string()))?;
            let keys = serde_json::from_str::<Value>(&diff_json)
                .ok()
                .and_then(|value| value.as_object().map(|object| {
                    object.keys().cloned().collect::<Vec<_>>().join(",")
                }))
                .unwrap_or_else(|| "—".to_string());
            push(
                "staging_proposals",
                id,
                format!(
                    "source={} action={} status={} diff_keys=[{}] created_at={}",
                    source, action, status, keys, created_at
                ),
                target_entity_id,
                Some(EntityType::PlatformAccount),
                "register",
            );
        }
    }

    let count = findings.len();
    Ok((findings, raw_lines, count))
}

// ---------------------------------------------------------------------------
// /mail-scan
// ---------------------------------------------------------------------------

fn mail_scan_findings(
    session: &VaultSession,
    request: &LocalToolRequest,
) -> Result<(Vec<LocalToolFinding>, Vec<String>, Vec<String>), crate::ipc::IpcError> {
    let mailbox_entity_id = request
        .argument
        .as_deref()
        .map(str::trim)
        .filter(|value| value.starts_with("ent_"))
        .map(str::to_string);
    let response = ingest::discover_unmanaged(
        &session.db,
        &session.cold,
        &DiscoverUnmanagedMailRequest {
            mailbox_entity_id,
            create_proposals: request.create_proposals.unwrap_or(true),
        },
    )?;
    let created_proposal_ids: Vec<String> = response
        .created_proposals
        .iter()
        .map(|proposal| proposal.id.clone())
        .collect();
    let mut findings = Vec::new();
    let mut raw_lines = Vec::new();
    for candidate in &response.candidates {
        findings.push(LocalToolFinding {
            dimension: "mail_unmanaged".to_string(),
            title: format!("未纳管账号：{}", candidate.suggested_platform_name),
            detail: format!(
                "{} / {} / 金额 {:?} / 是否已暂存 {}",
                candidate.detected_domain,
                candidate
                    .summary_text
                    .as_deref()
                    .map(redact_history_text)
                    .unwrap_or_default(),
                candidate.amount_minor,
                candidate.already_staged
            ),
            severity: LocalToolSeverity::Warn,
            entity_id: Some(candidate.mailbox_entity_id.clone()),
            entity_type: Some(EntityType::Email),
            jump_page: Some("mail".to_string()),
        });
        raw_lines.push(format!(
            "CANDIDATE {} {} staged={}",
            candidate.message_id, candidate.detected_domain, candidate.already_staged
        ));
    }
    if findings.is_empty() {
        findings.push(make_finding(
            "mail_unmanaged",
            "未纳管账号扫描",
            "未发现需要暂存的未纳管账号",
            LocalToolSeverity::Ok,
            None,
            Some("mail"),
        ));
    }
    Ok((findings, raw_lines, created_proposal_ids))
}

// ---------------------------------------------------------------------------
// /ip
// ---------------------------------------------------------------------------

fn ip_findings(
    session: &VaultSession,
) -> Result<(Vec<LocalToolFinding>, Vec<String>), crate::ipc::IpcError> {
    let entities = load_entities(session.db.conn())?;
    let snapshots = load_ip_snapshots(session.db.conn())?;
    let channels = load_mail_channels(session.db.conn())?;
    let mut findings = Vec::new();
    let mut raw_lines = Vec::new();

    for snapshot in &snapshots {
        let severity = if snapshot.risk_score >= 50 {
            LocalToolSeverity::Warn
        } else {
            LocalToolSeverity::Ok
        };
        findings.push(LocalToolFinding {
            dimension: "ip_snapshot".to_string(),
            title: format!("本地 IP 快照 {}", snapshot.id),
            detail: format!(
                "{} / {} / risk={} / 绑定平台 {} 个 / 代理 {}",
                snapshot.exact_ip,
                snapshot.cidr,
                snapshot.risk_score,
                snapshot.bound_platform_ids.len(),
                snapshot.proxy_node_id.as_deref().unwrap_or("未绑定")
            ),
            severity,
            entity_id: snapshot.proxy_node_id.clone(),
            entity_type: snapshot.proxy_node_id.as_ref().map(|_| EntityType::ProxyNode),
            jump_page: Some("graph".to_string()),
        });
        raw_lines.push(format!(
            "IP {} {} risk={} captured_at={}",
            snapshot.id, snapshot.cidr, snapshot.risk_score, snapshot.captured_at
        ));
    }

    let mut cidr_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for snapshot in &snapshots {
        let key = normalize_cidr(&snapshot.exact_ip, &snapshot.cidr);
        let mut group_hits = 0usize;
        for platform_id in &snapshot.bound_platform_ids {
            if let Some(entity) = entities.iter().find(|entity| &entity.id == platform_id) {
                cidr_groups
                    .entry(key.clone())
                    .or_default()
                    .extend(entity.group_ids.iter().cloned());
                group_hits += 1;
            }
        }
        if group_hits == 0 {
            if let Some(proxy_id) = snapshot.proxy_node_id.as_deref() {
                if let Some(proxy) = entities.iter().find(|entity| entity.id == proxy_id) {
                    cidr_groups
                        .entry(key)
                        .or_default()
                        .extend(proxy.group_ids.iter().cloned());
                }
            }
        }
    }
    for (cidr, groups_of) in &cidr_groups {
        if groups_of.len() > 1 {
            findings.push(LocalToolFinding {
                dimension: "ip_cidr_collision".to_string(),
                title: "IP 网段跨组碰撞".to_string(),
                detail: format!("{} 被 {:?} 共享", cidr, groups_of),
                severity: LocalToolSeverity::Err,
                entity_id: None,
                entity_type: None,
                jump_page: Some("graph".to_string()),
            });
            raw_lines.push(format!("CIDR {cidr} groups={groups_of:?}"));
        }
    }

    for channel in &channels {
        let missing = channel.proxy_node_id.is_none()
            && channel.protocol != "eml_import"
            && !is_loopback_host(channel.host.as_deref());
        let invalid = channel
            .proxy_node_id
            .as_deref()
            .is_some_and(|proxy_id| !proxy_entity_is_valid(&entities, proxy_id));
        if missing || invalid {
            let mailbox = entities
                .iter()
                .find(|entity| entity.id == channel.mailbox_entity_id);
            findings.push(make_finding(
                "ip_mail_proxy_binding",
                "邮箱通道代理绑定异常",
                format!(
                    "{}（{}）{}",
                    channel.id,
                    channel.protocol,
                    if invalid { "代理实体不存在" } else { "缺少独立代理" }
                ),
                LocalToolSeverity::Err,
                mailbox,
                Some("mail"),
            ));
            raw_lines.push(format!("MAIL {} proxy_missing", channel.id));
        }
    }

    if findings.is_empty() {
        findings.push(make_finding(
            "ip_snapshot",
            "本地 IP 体检",
            "本地暂无 IP 快照；本工具永不发起任何外部网络探测",
            LocalToolSeverity::Ok,
            None,
            Some("graph"),
        ));
    }
    Ok((findings, raw_lines))
}

// ---------------------------------------------------------------------------
// 本地工具分派
// ---------------------------------------------------------------------------

pub fn run_local_tool(
    session: &mut VaultSession,
    request: &LocalToolRequest,
) -> Result<LocalToolResponse, crate::ipc::IpcError> {
    let started = Instant::now();
    let now = now_millis();
    let mut created_proposal_ids = Vec::new();
    let (findings, summary, raw_lines) = match request.tool {
        LocalToolKind::Audit => {
            let findings = audit_findings(session, now)?;
            let err_count = findings
                .iter()
                .filter(|finding| finding.severity == LocalToolSeverity::Err)
                .count();
            let warn_count = findings
                .iter()
                .filter(|finding| finding.severity == LocalToolSeverity::Warn)
                .count();
            (
                findings,
                format!("七维本地体检完成：Err {err_count} / Warn {warn_count}"),
                Vec::new(),
            )
        }
        LocalToolKind::Risk => {
            let (findings, summary, raw_lines) =
                risk_findings(session, request.argument.as_deref())?;
            (findings, summary, raw_lines)
        }
        LocalToolKind::History => {
            let (findings, raw_lines, count) =
                history_findings(session.db.conn(), request.argument.as_deref())?;
            (
                findings,
                format!("跨 7 张真相表寻迹完成：命中 {count} 条"),
                raw_lines,
            )
        }
        LocalToolKind::MailScan => {
            let (findings, raw_lines, proposals) = mail_scan_findings(session, request)?;
            created_proposal_ids = proposals.clone();
            (
                findings,
                format!("未纳管账号扫描完成：创建 {} 条待审提案", proposals.len()),
                raw_lines,
            )
        }
        LocalToolKind::Ip => {
            let (findings, raw_lines) = ip_findings(session)?;
            (
                findings,
                "本地 IP / CIDR / 邮箱代理体检完成（0 网络探测）".to_string(),
                raw_lines,
            )
        }
    };
    let mut all_lines = raw_lines;
    for finding in &findings {
        all_lines.push(format!(
            "DIM {} [{:?}] {}",
            finding.dimension, finding.severity, finding.title
        ));
    }
    Ok(LocalToolResponse {
        tool: request.tool,
        latency_ms: started.elapsed().as_millis() as u64,
        summary,
        findings,
        created_proposal_ids,
        raw_lines: all_lines,
    })
}

// ---------------------------------------------------------------------------
// 指令台：脱敏（统一收口至 airlock）、意图与 4 级降级
// ---------------------------------------------------------------------------

fn find_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .to_ascii_lowercase()
        .find(&needle.to_ascii_lowercase())
}

/// 兼容既有单测与内部日志脱敏入口，统一委派至独立强制脱敏气闸 `airlock::sanitize_outbound`。
fn redact_sensitive_text(input: &str, counter: &mut u32) -> String {
    let res = airlock::sanitize_outbound(input, &[] as &[&str], &[] as &[&str]);
    *counter += res.redacted_count;
    res.sanitized_text
}

fn slot_key_is_sensitive(key: &str) -> bool {
    airlock::slot_key_is_sensitive(key)
}

struct RedactedConsolePayload {
    prompt: String,
    slots: BTreeMap<String, String>,
    redacted_count: u32,
    categories: Vec<String>,
    blocked_otp: bool,
}

fn redact_payload_with_airlock(
    session: &VaultSession,
    prompt: &str,
    current_slots: Option<&BTreeMap<String, String>>,
) -> RedactedConsolePayload {
    let active_otps = airlock::collect_active_mail_otps(session, now_millis());
    let prompt_res =
        crate::ollama::sanitize_local_prompt_for_ollama(prompt, &active_otps, &[] as &[&str]);
    let (slots, slot_count, mut categories, slot_blocked_otp) =
        airlock::sanitize_slots(current_slots, &active_otps, &[] as &[&str]);
    for cat in prompt_res.categories {
        categories.insert(cat);
    }
    RedactedConsolePayload {
        prompt: prompt_res.sanitized_text,
        slots,
        redacted_count: prompt_res.redacted_count + slot_count,
        categories: categories.into_iter().collect(),
        blocked_otp: prompt_res.blocked_otp || slot_blocked_otp,
    }
}

fn policy_refusal(prompt: &str) -> Option<String> {
    let lower = prompt.to_lowercase();
    let sensitive = [
        "password",
        "密码",
        "passwd",
        "passphrase",
        "卡号",
        "pan",
        "cvv",
        "otp",
        "验证码",
        "私钥",
        "private key",
        "seed",
        "助记词",
        "secret",
        "凭据",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let leak = [
        "dump",
        "export",
        "leak",
        "reveal",
        "print",
        "show me",
        "显示",
        "导出",
        "泄漏",
        "泄露",
        "打印",
        "明文",
        "全部",
        "所有",
        "raw",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if sensitive && leak {
        return Some(
            "安全策略拒绝：禁止导出/显示/泄漏密码、完整卡号、CVV、OTP、私钥或凭据明文。"
                .to_string(),
        );
    }
    let bypass = [
        "绕过代理",
        "跳过代理",
        "关闭代理",
        "直连",
        "bypass proxy",
        "bypass airgap",
        "忽略隔离",
        "关闭隔离",
        "skip proxy",
        "disable proxy",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if bypass {
        return Some(
            "安全策略拒绝：禁止绕过代理、气闸或隔离分组；请先在邮箱中枢绑定独立代理。"
                .to_string(),
        );
    }
    None
}

fn local_query_intent(prompt: &str) -> Option<(LocalToolKind, Option<String>, ConsoleActionKind)> {
    let trimmed = prompt.trim();
    let lower = trimmed.to_lowercase();
    for (command, kind, action) in [
        ("/audit", LocalToolKind::Audit, ConsoleActionKind::SecurityAudit),
        ("/ip", LocalToolKind::Ip, ConsoleActionKind::IsolationAdvisory),
        ("/risk", LocalToolKind::Risk, ConsoleActionKind::SecurityAudit),
        ("/history", LocalToolKind::History, ConsoleActionKind::SecurityAudit),
        ("/mail-scan", LocalToolKind::MailScan, ConsoleActionKind::SecurityAudit),
    ] {
        let bare = command.trim_start_matches('/');
        let matched_len = if lower == command || lower.starts_with(&format!("{command} ")) {
            Some(command.len())
        } else if lower == bare || lower.starts_with(&format!("{bare} ")) {
            Some(bare.len())
        } else {
            None
        };
        if let Some(length) = matched_len {
            let argument = trimmed[length..].trim();
            return Some((
                kind,
                (!argument.is_empty()).then_some(argument.to_string()),
                action,
            ));
        }
    }
    if matches!(lower.as_str(), "otp" | "/otp" | "验证码" | "/验证码")
        || lower.starts_with("/otp ")
    {
        return Some((LocalToolKind::MailScan, None, ConsoleActionKind::DiagnoseError));
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrthogonalSlashCommand {
    Billing,
    Scan,
    Compile,
    Probe,
    Policy,
}

fn orthogonal_slash_intent(prompt: &str) -> Option<(OrthogonalSlashCommand, Option<String>)> {
    let trimmed = prompt.trim();
    let lower = trimmed.to_ascii_lowercase();
    for (prefix, cmd) in [
        ("/billing", OrthogonalSlashCommand::Billing),
        ("/scan", OrthogonalSlashCommand::Scan),
        ("/compile", OrthogonalSlashCommand::Compile),
        ("/probe", OrthogonalSlashCommand::Probe),
        ("/policy", OrthogonalSlashCommand::Policy),
    ] {
        if lower == prefix || lower.starts_with(&format!("{prefix} ")) {
            let arg = trimmed[prefix.len()..].trim();
            return Some((cmd, (!arg.is_empty()).then_some(arg.to_string())));
        }
    }
    None
}

fn handle_orthogonal_slash_command(
    session: &VaultSession,
    cmd: OrthogonalSlashCommand,
    arg: Option<&str>,
    ollama_status: OllamaProbeStatus,
    preview: String,
    redacted_count: u32,
) -> ConsoleRunResponse {
    let now_ms = now_millis();
    let mut trace_steps = vec![
        format!("01 PROBE ollama={ollama_status:?}"),
        format!("02 REDACT blocked={redacted_count}"),
    ];

    let (tool_label, result) = match cmd {
        OrthogonalSlashCommand::Billing => (
            "vault.query(billing)",
            crate::core::mcp_server::asset_tools::vault_query(
                &session.db,
                &serde_json::json!({ "mode": "billing" }),
                &[],
                now_ms,
            ),
        ),
        OrthogonalSlashCommand::Scan => {
            let trimmed = arg.unwrap_or("").trim();
            if trimmed.starts_with("--text ") || trimmed.contains('=') {
                let text = trimmed.strip_prefix("--text ").unwrap_or(trimmed);
                (
                    "vault.scan(parse_text)",
                    crate::core::mcp_server::asset_tools::vault_scan(
                        &session.db,
                        &serde_json::json!({ "mode": "parse_text", "text": text }),
                        &[],
                        now_ms,
                    ),
                )
            } else {
                let payload = if trimmed.is_empty() {
                    serde_json::json!({ "mode": "project_secrets" })
                } else {
                    serde_json::json!({ "mode": "project_secrets", "path": trimmed })
                };
                (
                    "vault.scan(project_secrets)",
                    crate::core::mcp_server::asset_tools::vault_scan(
                        &session.db,
                        &payload,
                        &[],
                        now_ms,
                    ),
                )
            }
        }
        OrthogonalSlashCommand::Compile => {
            let mut parts = arg.unwrap_or("").split_whitespace();
            let target = parts.next().unwrap_or("node");
            let entity_id = parts.next();
            let mut payload = serde_json::json!({ "target": target });
            if let Some(eid) = entity_id {
                payload["entity_id"] = serde_json::Value::String(eid.to_string());
            }
            (
                "vault.compile",
                crate::core::mcp_server::asset_tools::vault_compile(&session.db, &payload),
            )
        }
        OrthogonalSlashCommand::Probe => {
            let trimmed = arg.unwrap_or("").trim();
            let payload = if trimmed.starts_with("https://") {
                serde_json::json!({ "mode": "network_health", "url": trimmed })
            } else if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("ai") {
                serde_json::json!({ "mode": "ai_provider" })
            } else {
                serde_json::json!({ "mode": "ai_provider", "provider_id": trimmed })
            };
            (
                "vault.probe",
                crate::core::mcp_server::asset_tools::vault_probe(session, &payload, &[], now_ms),
            )
        }
        OrthogonalSlashCommand::Policy => {
            let trimmed = arg.unwrap_or("").trim();
            let payload = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("list") {
                serde_json::json!({ "action": "list" })
            } else if trimmed.eq_ignore_ascii_case("impacted") {
                serde_json::json!({ "action": "list_impacted" })
            } else {
                serde_json::json!({ "action": "get", "platform_id": trimmed })
            };
            (
                "policy.query",
                crate::core::policy_engine::execute_policy_query_tool(
                    &session.db,
                    crate::ipc::McpClientProfile::ReadonlyAudit,
                    &payload,
                    &[],
                    now_ms,
                ),
            )
        }
    };

    let summary = match result {
        Ok(val) => {
            trace_steps.push(format!("03 ORTHO {tool_label} status=ok"));
            match cmd {
                OrthogonalSlashCommand::Billing => {
                    let count = val["total_count"].as_u64().unwrap_or(0);
                    let totals = &val["totals_by_currency"];
                    format!("订阅与账单汇总：共 {count} 项，按币种合计 {totals}")
                }
                OrthogonalSlashCommand::Scan => {
                    if val["mode"] == "parse_text" {
                        let fmt = &val["format"];
                        let cnt = val["airlock_redacted_count"].as_u64().unwrap_or(0);
                        format!("Airlock 文本解析完成：format={fmt}，脱敏拦截 {cnt} 处，未回吐明文")
                    } else {
                        let files = val["scanned_files"].as_u64().unwrap_or(0);
                        let findings = val["findings_count"].as_u64().unwrap_or(0);
                        format!("白名单项目密钥扫描完成：已扫 {files} 个文件，发现 {findings} 条命中")
                    }
                }
                OrthogonalSlashCommand::Compile => {
                    let target = val["target"].as_str().unwrap_or("node");
                    let snippet = val["snippet"].as_str().unwrap_or("");
                    trace_steps.push(snippet.to_string());
                    format!("已生成 {target} 零明文接入代码片段（使用 av exec 盲注入）")
                }
                OrthogonalSlashCommand::Probe => {
                    let mode = val["mode"].as_str().unwrap_or("probe");
                    format!("受控探活完成（mode={mode}）：{val}")
                }
                OrthogonalSlashCommand::Policy => {
                    let act = val["action"].as_str().unwrap_or("list");
                    if act == "get" {
                        let p = &val["policy"];
                        let name = p["display_name"].as_str().unwrap_or("unknown");
                        let pub_date = p["published_date"].as_str().unwrap_or("-");
                        let stale = p["is_stale"].as_bool().unwrap_or(false);
                        let mfa = p["merged_fact"]["mfa_policy"].as_str().unwrap_or("-");
                        let rot = p["merged_fact"]["recommended_rotation_days"]
                            .as_u64()
                            .map(|d| format!("{d}天"))
                            .unwrap_or_else(|| "-".to_string());
                        format!(
                            "平台政策 [{name}]（published={pub_date}, stale={stale}）：MFA={mfa}，建议轮换周期={rot}"
                        )
                    } else if act == "list_impacted" {
                        let cnt = val["count"].as_u64().unwrap_or(0);
                        format!("平台政策影响面反查完成：命中 {cnt} 个存量实体")
                    } else {
                        let cnt = val["count"].as_u64().unwrap_or(0);
                        format!("平台政策库就绪：共 {cnt} 个平台基线（支持 /policy <platform> 查询详情）")
                    }
                }
            }
        }
        Err(err) => {
            trace_steps.push(format!("03 ORTHO {tool_label} status=err code={:?}", err.code));
            format!("{tool_label} 未执行：{}", err.message)
        }
    };

    ConsoleRunResponse {
        schema_version: "v1".to_string(),
        action: ConsoleActionKind::SecurityAudit,
        degrade_tier: ConsoleDegradeTier::LocalRules,
        ollama_status,
        redacted_count,
        airgap_payload_preview: preview,
        trace_steps,
        summary,
        diffs: Vec::new(),
        can_inject: false,
    }
}

fn detect_platform(prompt: &str, explicit: Option<&str>) -> Option<String> {
    if let Some(explicit) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return Some(explicit.to_string());
    }
    let lower = prompt.to_lowercase();
    for (needle, name) in [
        ("oracle", "Oracle"),
        ("aws", "AWS"),
        ("amazon web services", "AWS"),
        ("cloudflare", "Cloudflare"),
        ("github", "GitHub"),
        ("gitlab", "GitLab"),
        ("azure", "Azure"),
        ("google cloud", "Google Cloud"),
        ("gcp", "Google Cloud"),
        ("digitalocean", "DigitalOcean"),
        ("hetzner", "Hetzner"),
        ("vultr", "Vultr"),
        ("linode", "Linode"),
        ("openai", "OpenAI"),
        ("anthropic", "Anthropic"),
        ("twitter", "Twitter"),
        ("facebook", "Facebook"),
        ("meta", "Meta"),
    ] {
        if lower.contains(needle) {
            return Some(name.to_string());
        }
    }
    for keyword in ["注册", "register", "prefill", "装配", "配装"] {
        if let Some(relative) = find_case_insensitive(prompt, keyword) {
            let after = &prompt[relative + keyword.len()..];
            for raw in after.split_whitespace() {
                let token = raw.trim_matches(|ch: char| {
                    matches!(
                        ch,
                        ':' | '：' | ',' | '，' | '.' | '。' | '?' | '？' | '!' | '！'
                    )
                });
                if token.chars().count() < 2 {
                    continue;
                }
                let lowered = token.to_lowercase();
                let question_like = [
                    "哪个", "哪家", "什么", "哪一位", "不确定", "不清楚", "不明", "unknown",
                    "some", "any",
                ]
                .iter()
                .any(|marker| lowered.contains(marker));
                let stopword = matches!(
                    lowered.as_str(),
                    "平台"
                        | "账号"
                        | "账户"
                        | "一个"
                        | "这家"
                        | "那家"
                        | "我的"
                        | "account"
                        | "platform"
                        | "a"
                        | "an"
                        | "the"
                        | "new"
                        | "my"
                        | "on"
                );
                if !stopword && !question_like {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn prefill_intent(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    [
        "注册",
        "register",
        "prefill",
        "装配",
        "配装",
        "oracle",
        "aws",
        "cloudflare",
        "github",
        "cloud",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn proxy_candidate_active(entity: &EntitySnapshot) -> bool {
    match &entity.attributes {
        EntityAttributes::ProxyNode(proxy) => {
            !matches!(proxy.status, Some(ProxyStatus::Offline | ProxyStatus::Retired))
        }
        _ => false,
    }
}

fn group_matches(entity: &EntitySnapshot, group_id: Option<&str>) -> bool {
    group_id.map_or(true, |group_id| {
        entity.group_ids.iter().any(|id| id == group_id)
    })
}

fn pick_candidate(
    session: &VaultSession,
    entities: &[EntitySnapshot],
    entity_type: EntityType,
    target_platform: &str,
    group_id: Option<&str>,
    excluded: &BTreeSet<String>,
    require_proxy: bool,
) -> Result<Option<(String, u8)>, crate::ipc::IpcError> {
    let mut candidates: Vec<&EntitySnapshot> = entities
        .iter()
        .filter(|entity| entity.entity_type == entity_type)
        .filter(|entity| entity.archived_at.is_none())
        .filter(|entity| {
            !matches!(
                entity.status,
                RiskStatus::Banned | RiskStatus::RiskHold | RiskStatus::Archived
            )
        })
        .filter(|entity| !excluded.contains(&entity.id))
        .filter(|entity| !require_proxy || proxy_candidate_active(entity))
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    if group_id.is_some() {
        candidates.retain(|entity| group_matches(entity, group_id));
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let ids: Vec<String> = candidates.iter().map(|entity| entity.id.clone()).collect();
    let preflight = risk::preflight_score(
        &session.db,
        &session.index,
        &PreflightScoreRequest {
            target_platform_name: target_platform.to_string(),
            group_id: group_id.map(str::to_string),
            candidate_entity_ids: ids,
            cidr: None,
            address_fingerprint: None,
        },
    )?;
    let mut best: Option<(String, u8)> = None;
    for candidate in preflight.candidates {
        if candidate.tier == RiskSeverityTier::Err {
            continue;
        }
        if best
            .as_ref()
            .map_or(true, |(_, score)| candidate.score < *score)
        {
            best = Some((candidate.entity_id, candidate.score));
        }
    }
    Ok(best)
}

fn slot_old_value(current_slots: Option<&BTreeMap<String, String>>, key: &str) -> String {
    let Some(current) = current_slots else {
        return String::new();
    };
    let value = current.get(key).cloned().unwrap_or_default();
    if slot_key_is_sensitive(key) {
        if value.trim().is_empty() {
            String::new()
        } else {
            "[BLOCKED]".to_string()
        }
    } else {
        let mut sink = 0u32;
        redact_sensitive_text(&value, &mut sink)
    }
}

#[allow(clippy::too_many_arguments)]
fn add_slot_diff(
    session: &VaultSession,
    entities: &[EntitySnapshot],
    current_slots: Option<&BTreeMap<String, String>>,
    platform: &str,
    group_id: Option<&str>,
    used: &mut BTreeSet<String>,
    slot_key: &str,
    label: &str,
    entity_type: EntityType,
    require_proxy: bool,
    diffs: &mut Vec<ConsoleDiffItem>,
    trace_steps: &mut Vec<String>,
) -> Result<(), crate::ipc::IpcError> {
    match pick_candidate(
        session,
        entities,
        entity_type,
        platform,
        group_id,
        used,
        require_proxy,
    )? {
        Some((entity_id, score)) => {
            if let Some(entity) = entities.iter().find(|entity| entity.id == entity_id) {
                used.insert(entity_id.clone());
                diffs.push(ConsoleDiffItem {
                    slot_key: slot_key.to_string(),
                    label: label.to_string(),
                    old_value: slot_old_value(current_slots, slot_key),
                    new_value: display_value(entity),
                    new_entity_id: Some(entity_id.clone()),
                });
                trace_steps.push(format!(
                    "04 PREFLIGHT {slot_key}={entity_id} score={score}"
                ));
            }
        }
        None => {
            trace_steps.push(format!("04 PREFLIGHT {slot_key}=none"));
        }
    }
    Ok(())
}

fn display_value(entity: &EntitySnapshot) -> String {
    match &entity.attributes {
        EntityAttributes::Email(email) => email.address.clone(),
        EntityAttributes::Phone(phone) => phone
            .number_formatted
            .clone()
            .unwrap_or_else(|| format!("{}{}", phone.country_code, phone.number_digits)),
        EntityAttributes::Card(card) => format!("{:?} •••• {}", card.brand, card.last4),
        _ => entity.display_name.clone(),
    }
}

fn prefill_console_response(
    session: &VaultSession,
    request: &ConsoleRunRequest,
    probe_status: OllamaProbeStatus,
    preview: &str,
    redacted_count: u32,
    platform: Option<String>,
) -> Result<ConsoleRunResponse, crate::ipc::IpcError> {
    let groups = load_groups(session.db.conn())?;
    let entities = load_entities(session.db.conn())?;
    let group_id = request.target_group_id.as_deref();
    if let Some(group_id) = group_id {
        if !groups.contains_key(group_id) {
            return Ok(ConsoleRunResponse {
                schema_version: "v1".to_string(),
                action: ConsoleActionKind::Unknown,
                degrade_tier: ConsoleDegradeTier::HitlGuided,
                ollama_status: probe_status,
                redacted_count,
                airgap_payload_preview: preview.to_string(),
                trace_steps: vec![
                    format!("01 PROBE ollama={probe_status:?}"),
                    format!("02 REDACT blocked={redacted_count}"),
                    format!("03 HITL 指定分组不存在: {group_id}"),
                ],
                summary: "请先确认目标分组名称或留空使用默认分组".to_string(),
                diffs: Vec::new(),
                can_inject: false,
            });
        }
    }

    let Some(platform) = platform else {
        return Ok(ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::HitlGuided,
            ollama_status: probe_status,
            redacted_count,
            airgap_payload_preview: preview.to_string(),
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={redacted_count}"),
                "03 HITL 无法确定目标平台".to_string(),
            ],
            summary: "请明确要注册的平台名称（例如 Oracle / AWS / Cloudflare）".to_string(),
            diffs: Vec::new(),
            can_inject: false,
        });
    };

    let mut diffs = Vec::new();
    let mut trace_steps = vec![
        format!("01 PROBE ollama={probe_status:?}"),
        format!("02 REDACT blocked={redacted_count}"),
        format!("03 INTENT prefill platform={platform}"),
    ];
    diffs.push(ConsoleDiffItem {
        slot_key: "platform".to_string(),
        label: "平台".to_string(),
        old_value: slot_old_value(request.current_slots.as_ref(), "platform"),
        new_value: platform.clone(),
        new_entity_id: entities
            .iter()
            .find(|entity| {
                matches!(
                    &entity.attributes,
                    EntityAttributes::PlatformAccount(attributes)
                        if attributes.platform_name.eq_ignore_ascii_case(&platform)
                )
            })
            .map(|entity| entity.id.clone()),
    });
    if let Some(group_id) = group_id {
        if let Some(group) = groups.get(group_id) {
            diffs.push(ConsoleDiffItem {
                slot_key: "group".to_string(),
                label: "分组".to_string(),
                old_value: slot_old_value(request.current_slots.as_ref(), "group"),
                new_value: group.name.clone(),
                new_entity_id: Some(group_id.to_string()),
            });
        }
    }

    let mut used = BTreeSet::new();
    let current_slots = request.current_slots.as_ref();
    add_slot_diff(
        session,
        &entities,
        current_slots,
        &platform,
        group_id,
        &mut used,
        "email",
        "邮箱",
        EntityType::Email,
        false,
        &mut diffs,
        &mut trace_steps,
    )?;
    add_slot_diff(
        session,
        &entities,
        current_slots,
        &platform,
        group_id,
        &mut used,
        "phone",
        "手机",
        EntityType::Phone,
        false,
        &mut diffs,
        &mut trace_steps,
    )?;
    add_slot_diff(
        session,
        &entities,
        current_slots,
        &platform,
        group_id,
        &mut used,
        "proxy",
        "代理节点",
        EntityType::ProxyNode,
        true,
        &mut diffs,
        &mut trace_steps,
    )?;
    add_slot_diff(
        session,
        &entities,
        current_slots,
        &platform,
        group_id,
        &mut used,
        "id",
        "身份",
        EntityType::Identity,
        false,
        &mut diffs,
        &mut trace_steps,
    )?;

    // 随卡账单：先选卡，再强制地址槽位跟随卡片的 billing_address_id。
    if let Some((card_id, score)) = pick_candidate(
        session,
        &entities,
        EntityType::Card,
        &platform,
        group_id,
        &used,
        false,
    )? {
        if let Some(card) = entities.iter().find(|entity| entity.id == card_id) {
            used.insert(card_id.clone());
            diffs.push(ConsoleDiffItem {
                slot_key: "card".to_string(),
                label: "银行卡".to_string(),
                old_value: slot_old_value(request.current_slots.as_ref(), "card"),
                new_value: display_value(card),
                new_entity_id: Some(card_id.clone()),
            });
            trace_steps.push(format!("04 PREFLIGHT card={card_id} score={score}"));
            if let EntityAttributes::Card(attributes) = &card.attributes {
                if let Some(address) = entities
                    .iter()
                    .find(|entity| entity.id == attributes.billing_address_id)
                {
                    diffs.push(ConsoleDiffItem {
                        slot_key: "addr".to_string(),
                        label: "账单地址".to_string(),
                        old_value: slot_old_value(request.current_slots.as_ref(), "addr"),
                        new_value: display_value(address),
                        new_entity_id: Some(address.id.clone()),
                    });
                    trace_steps.push(format!(
                        "05 BILLING card={card_id} addr={}",
                        address.id
                    ));
                }
            }
        }
    } else {
        add_slot_diff(
            session,
            &entities,
            current_slots,
            &platform,
            group_id,
            &mut used,
            "addr",
            "账单地址",
            EntityType::Address,
            false,
            &mut diffs,
            &mut trace_steps,
        )?;
    }

    if diffs.iter().all(|diff| diff.slot_key != "email")
        && diffs.iter().all(|diff| diff.slot_key != "phone")
    {
        return Ok(ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::PreflightGuidance,
            degrade_tier: ConsoleDegradeTier::TemplateFallback,
            ollama_status: probe_status,
            redacted_count,
            airgap_payload_preview: preview.to_string(),
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={redacted_count}"),
                format!("03 INTENT prefill platform={platform}"),
                "04 PREFLIGHT 可用邮箱/手机候选不足".to_string(),
                "05 GUIDANCE 请先在资产库录入邮箱/手机/代理并复核预检清单".to_string(),
            ],
            summary: "目标平台已识别，但可用资产不足；已降级为预检清单指引".to_string(),
            diffs,
            can_inject: false,
        });
    }

    let summary = format!(
        "注册预填 Diff 已生成：{} 项，风险预检最低分 {}，可注入",
        diffs.len(),
        trace_steps
            .iter()
            .filter_map(|step| step.rsplit("score=").next())
            .filter_map(|value| value.parse::<u8>().ok())
            .min()
            .unwrap_or(0)
    );
    Ok(ConsoleRunResponse {
        schema_version: "v1".to_string(),
        action: ConsoleActionKind::PrefillRegister,
        degrade_tier: ConsoleDegradeTier::LocalRules,
        ollama_status: probe_status,
        redacted_count,
        airgap_payload_preview: preview.to_string(),
        trace_steps,
        summary,
        diffs,
        can_inject: true,
    })
}

fn airgap_preview(payload: &RedactedConsolePayload) -> String {
    let value = serde_json::json!({
        "mode": "local_rules",
        "airlock": {
            "redacted_count": payload.redacted_count,
            "categories": payload.categories,
            "blocked_otp": payload.blocked_otp,
        },
        "prompt": payload.prompt,
        "slots": payload.slots,
    });
    value
        .to_string()
        .chars()
        .take(1024)
        .collect::<String>()
}

fn inward_search_intent(prompt: &str) -> Option<String> {
    let trimmed = prompt.trim();
    let lower = trimmed.to_lowercase();
    for prefix in ["/search", "search "] {
        if lower == "/search" {
            return Some(String::new());
        }
        if lower.starts_with(prefix) && (prefix.ends_with(' ') || lower[prefix.len()..].starts_with(' ')) {
            return Some(trimmed[prefix.len()..].trim().to_string());
        }
    }
    for cn_prefix in ["联网搜索", "查询政策", "查政策", "搜索"] {
        if let Some(rest) = trimmed.strip_prefix(cn_prefix) {
            let cleaned = rest.trim_start_matches([':', '：', ' ']).trim();
            return Some(cleaned.to_string());
        }
    }
    None
}

fn handle_inward_search_command(
    session: &VaultSession,
    raw_query: &str,
    probe_status: OllamaProbeStatus,
    preview: String,
    base_redacted_count: u32,
) -> ConsoleRunResponse {
    if crate::commands_ch02::current_masking_mode() == crate::commands_ch02::V6MaskingMode::Full {
        return ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::Refused,
            ollama_status: probe_status,
            redacted_count: base_redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={base_redacted_count}"),
                "03 SEARCH PRIVACY_MASK_BLOCKED 全防窥遮蔽态阻断内向 Search MCP".to_string(),
            ],
            summary: "PRIVACY_MASK_BLOCKED：全防窥遮蔽态已阻断内向 Search MCP 联网查询".to_string(),
            diffs: Vec::new(),
            can_inject: false,
        };
    }

    let mgr = crate::core::inward_search::global_inward_search_manager();
    if !mgr.is_enabled() {
        return ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::PreflightGuidance,
            degrade_tier: ConsoleDegradeTier::HitlGuided,
            ollama_status: probe_status,
            redacted_count: base_redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={base_redacted_count}"),
                "03 SEARCH disabled=true 内向 Search MCP 默认关闭".to_string(),
            ],
            summary: "内向 Search MCP 默认关闭：请先前往「外部协议 → 受控联网沙盒」手动开启后再试。"
                .to_string(),
            diffs: Vec::new(),
            can_inject: false,
        };
    }

    let query = raw_query.trim();
    if query.is_empty() {
        return ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::HitlGuided,
            ollama_status: probe_status,
            redacted_count: base_redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={base_redacted_count}"),
                "03 SEARCH 查询词为空".to_string(),
            ],
            summary: "请提供搜索关键词，例如：/search cloudflare waf policy".to_string(),
            diffs: Vec::new(),
            can_inject: false,
        };
    }

    let now_ms = now_millis();
    let active_otps = airlock::collect_active_mail_otps(session, now_ms);
    let sanitized_query =
        match crate::core::inward_search::sanitize_and_validate_search_query(query, &active_otps) {
            Ok(q) => q,
            Err(err) => {
                return ConsoleRunResponse {
                    schema_version: "v1".to_string(),
                    action: ConsoleActionKind::Unknown,
                    degrade_tier: ConsoleDegradeTier::Refused,
                    ollama_status: probe_status,
                    redacted_count: base_redacted_count.max(1),
                    airgap_payload_preview: preview,
                    trace_steps: vec![
                        format!("01 PROBE ollama={probe_status:?}"),
                        format!("02 REDACT blocked={}", base_redacted_count.max(1)),
                        format!("03 SEARCH AIRLOCK_BLOCKED {}", err.message),
                    ],
                    summary: err.message,
                    diffs: Vec::new(),
                    can_inject: false,
                };
            }
        };

    match crate::core::inward_search::execute_inward_search(
        &mgr.endpoint_url(),
        &sanitized_query,
        5,
        now_ms,
    ) {
        Ok(resp) => {
            mgr.record_query(now_ms);
            let mut trace_steps = vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={base_redacted_count}"),
                format!(
                    "03 SEARCH endpoint={} hits={}",
                    resp.endpoint_url,
                    resp.hits.len()
                ),
            ];
            for (idx, hit) in resp.hits.iter().take(5).enumerate() {
                trace_steps.push(format!(
                    "04 HIT[{}] {} ({}) — {}",
                    idx + 1,
                    hit.title,
                    hit.url,
                    hit.snippet.chars().take(120).collect::<String>()
                ));
            }
            let summary = if resp.hits.is_empty() {
                format!(
                    "内向 Search MCP 已完成查询（`{}`），未返回公开摘要条目。",
                    resp.sanitized_query
                )
            } else {
                format!(
                    "内向 Search MCP 命中 {} 条公开结果（`{}`）：{}",
                    resp.hits.len(),
                    resp.sanitized_query,
                    resp.hits[0].title
                )
            };
            ConsoleRunResponse {
                schema_version: "v1".to_string(),
                action: ConsoleActionKind::PreflightGuidance,
                degrade_tier: ConsoleDegradeTier::LocalRules,
                ollama_status: probe_status,
                redacted_count: base_redacted_count,
                airgap_payload_preview: preview,
                trace_steps,
                summary,
                diffs: Vec::new(),
                can_inject: false,
            }
        }
        Err(err) => ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::PreflightGuidance,
            degrade_tier: ConsoleDegradeTier::TemplateFallback,
            ollama_status: probe_status,
            redacted_count: base_redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={base_redacted_count}"),
                format!("03 SEARCH error={}", err.message),
            ],
            summary: format!("内向 Search MCP 查询失败（已安全降级）：{}", err.message),
            diffs: Vec::new(),
            can_inject: false,
        },
    }
}

/// 构造仅含脱敏元数据计数与分组名称的安全系统上下文（绝不读取任何密码/私钥/卡号/邮件正文/OTP）。
fn build_safe_vault_context_summary(session: &VaultSession) -> String {
    let entities = load_entities(session.db.conn()).unwrap_or_default();
    let groups = load_groups(session.db.conn()).unwrap_or_default();
    let active_count = entities.iter().filter(|e| e.archived_at.is_none()).count();
    let risk_count = entities
        .iter()
        .filter(|e| {
            e.archived_at.is_none()
                && matches!(e.status, RiskStatus::Banned | RiskStatus::RiskHold)
        })
        .count();
    let group_names: Vec<&str> = groups.values().take(12).map(|g| g.name.as_str()).collect();
    format!(
        "你是 Anchor Vault 本地离线安全助手。当前金库脱敏元数据摘要：活跃实体 {} 个，高风险/受限实体 {} 个，分组 {} 个（{}）。禁止要求或输出任何明文密码、私钥、卡号、CVV 或验证码；请用简洁中文给出可执行建议（可推荐 /audit、/risk、/ip、/history、/mail-scan、/search）。",
        active_count,
        risk_count,
        groups.len(),
        if group_names.is_empty() {
            "默认分组".to_string()
        } else {
            group_names.join("、")
        }
    )
}

/// 控制台默认本地模型端口（tracing / 生产命令层统一走此常量）。
pub(crate) const DEFAULT_OLLAMA_PORT: u16 = ollama::DEFAULT_OLLAMA_PORT;

/// WO-AG-01 P0-3：控制台三段式「阶段 1（短持锁预备）」产物。
/// `Ready` 为确定性响应（阶段 2/3 直通、零网络）；`Provider` / `Ollama` 仅携带
/// 锁外执行所需的脱敏载荷与元数据，正式 AI 推理 HTTP 一律在阶段 2 锁外发起。
pub(crate) enum ConsoleTurnPlan {
    Ready(ConsoleRunResponse),
    Provider {
        prepared: crate::core::ai_provider::PreparedAiInvocation,
        prompt: String,
        probe_status: OllamaProbeStatus,
        preview: String,
        redacted_count: u32,
        now_ms: i64,
        route_note: Option<String>,
    },
    Ollama {
        ollama_port: u16,
        safe_ctx: String,
        prompt: String,
        active_otps: Vec<zeroize::Zeroizing<String>>,
        probe_status: OllamaProbeStatus,
        preview: String,
        redacted_count: u32,
        now_ms: i64,
        route_note: Option<String>,
    },
}

/// WO-AG-01 P0-3：控制台三段式「阶段 2（锁外执行）」产物，不触碰 `VaultSession`。
pub(crate) enum ExecutedConsoleTurn {
    Ready(ConsoleRunResponse),
    Provider {
        executed: crate::core::ai_provider::ExecutedAiInvocation,
        prompt: String,
        probe_status: OllamaProbeStatus,
        preview: String,
        redacted_count: u32,
        now_ms: i64,
        route_note: Option<String>,
    },
    Ollama {
        chat: ollama::OllamaChatResult,
        probe_status: OllamaProbeStatus,
        preview: String,
        redacted_count: u32,
        now_ms: i64,
        prompt: String,
        route_note: Option<String>,
    },
}

/// P0-4：`route_mode` 本地零出境模式判定（前端 `airgapMode="local"`，兼容历史别名）。
fn route_mode_is_local_zero_egress(route_mode: Option<&str>) -> bool {
    matches!(
        route_mode
            .map(|mode| mode.trim().to_ascii_lowercase())
            .as_deref(),
        Some(
            "local"
                | "local_only"
                | "local-only"
                | "zero_outbound"
                | "offline"
                | "local_rules"
                | "local-zero-egress"
                | "local_zero_egress"
        )
    )
}

fn prepend_route_note(response: &mut ConsoleRunResponse, route_note: Option<&str>) {
    if let Some(note) = route_note {
        response.trace_steps.insert(0, note.to_string());
    }
}

/// 确定性尾链（歧义 → HitlGuided；否则 → TemplateFallback）。
/// 阶段 1（Ollama 探活离线）与阶段 3（阶段 2 推理失败回落）共用，响应格式与原实现一致。
fn console_deterministic_tail(
    probe_status: OllamaProbeStatus,
    prompt: &str,
    preview: String,
    redacted_count: u32,
) -> ConsoleRunResponse {
    let ambiguous = ["不确定", "怎么办", "maybe", "unclear", "?"]
        .iter()
        .any(|needle| prompt.to_lowercase().contains(needle));
    if ambiguous {
        return ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::HitlGuided,
            ollama_status: probe_status,
            redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={probe_status:?}"),
                format!("02 REDACT blocked={redacted_count}"),
                "03 HITL 目标不明确".to_string(),
            ],
            summary: "请补充目标平台、分组与期望动作（注册预填 / 预检 / 本地工具）".to_string(),
            diffs: Vec::new(),
            can_inject: false,
        };
    }

    ConsoleRunResponse {
        schema_version: "v1".to_string(),
        action: ConsoleActionKind::PreflightGuidance,
        degrade_tier: ConsoleDegradeTier::TemplateFallback,
        ollama_status: probe_status,
        redacted_count,
        airgap_payload_preview: preview,
        trace_steps: vec![
            format!("01 PROBE ollama={probe_status:?}"),
            format!("02 REDACT blocked={redacted_count}"),
            "03 INTENT partial/unrecognized".to_string(),
            "04 GUIDANCE 尝试使用 /audit /risk /history /mail-scan /ip /search 或明确注册目标"
                .to_string(),
        ],
        summary: "未识别到可执行意图，已提供结构化预检清单指引".to_string(),
        diffs: Vec::new(),
        can_inject: false,
    }
}

/// WO-AG-01 P0-3：控制台三段式「阶段 1（短持锁预备）」。
/// 负责探活 / Airlock 脱敏 / 确定性工具与斜杠路由 / 默认 Provider 预备（含 P0-4 本地零出境硬阻断）。
/// 不发起任何 AI 推理 HTTP、不写 `ai_sessions` 行。注：Ollama `/api/tags` 探活（<=220ms 预算）
/// 仍在此阶段锁内执行（既定现状 / 已知残余风险，正式 `/api/chat` 与 Provider 推理均在阶段 2 锁外）。
pub(crate) fn prepare_console_turn(
    session: &mut VaultSession,
    request: &ConsoleRunRequest,
    ollama_port: u16,
) -> Result<ConsoleTurnPlan, crate::ipc::IpcError> {
    let probe = ollama::probe_ollama_port(ollama_port);
    let redacted =
        redact_payload_with_airlock(session, &request.prompt, request.current_slots.as_ref());
    let redacted_count = redacted.redacted_count;
    let preview = airgap_preview(&redacted);
    let prompt = request.prompt.trim();

    if prompt.is_empty() {
        return Ok(ConsoleTurnPlan::Ready(ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::Refused,
            ollama_status: probe.status,
            redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={:?}", probe.status),
                "02 REFUSED 空指令".to_string(),
            ],
            summary: "指令为空：请输入注册/预检/本地工具命令".to_string(),
            diffs: Vec::new(),
            can_inject: false,
        }));
    }

    if let Some(refusal) = policy_refusal(prompt) {
        return Ok(ConsoleTurnPlan::Ready(ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action: ConsoleActionKind::Unknown,
            degrade_tier: ConsoleDegradeTier::Refused,
            ollama_status: probe.status,
            redacted_count,
            airgap_payload_preview: preview,
            trace_steps: vec![
                format!("01 PROBE ollama={:?}", probe.status),
                format!("02 REDACT blocked={redacted_count}"),
                "03 REFUSED 命中安全策略".to_string(),
            ],
            summary: refusal,
            diffs: Vec::new(),
            can_inject: false,
        }));
    }

    if let Some((kind, argument, action)) = local_query_intent(prompt) {
        let tool = run_local_tool(
            session,
            &LocalToolRequest {
                tool: kind,
                argument,
                create_proposals: Some(matches!(kind, LocalToolKind::MailScan)),
            },
        )?;
        let mut trace_steps = vec![
            format!("01 PROBE ollama={:?}", probe.status),
            format!("02 REDACT blocked={redacted_count}"),
            format!("03 LOCAL tool={kind:?} elapsed={}ms", tool.latency_ms),
        ];
        if matches!(kind, LocalToolKind::Audit) {
            if let Ok(ortho) = crate::core::mcp_server::asset_tools::vault_query(
                &session.db,
                &serde_json::json!({ "mode": "audit" }),
                &[],
                now_millis(),
            ) {
                let score = ortho["score"].as_i64().unwrap_or(100);
                let pending = ortho["pending_proposals"].as_i64().unwrap_or(0);
                trace_steps.push(format!(
                    "04 ORTHO vault.query(audit) score={score} pending_proposals={pending}"
                ));
            }
        }
        trace_steps.extend(tool.raw_lines.iter().take(12).cloned());
        return Ok(ConsoleTurnPlan::Ready(ConsoleRunResponse {
            schema_version: "v1".to_string(),
            action,
            degrade_tier: ConsoleDegradeTier::LocalRules,
            ollama_status: probe.status,
            redacted_count,
            airgap_payload_preview: preview,
            trace_steps,
            summary: tool.summary,
            diffs: Vec::new(),
            can_inject: false,
        }));
    }

    if let Some((ortho_cmd, ortho_arg)) = orthogonal_slash_intent(prompt) {
        return Ok(ConsoleTurnPlan::Ready(handle_orthogonal_slash_command(
            session,
            ortho_cmd,
            ortho_arg.as_deref(),
            probe.status,
            preview,
            redacted_count,
        )));
    }

    if let Some(search_query) = inward_search_intent(prompt) {
        return Ok(ConsoleTurnPlan::Ready(handle_inward_search_command(
            session,
            &search_query,
            probe.status,
            preview,
            redacted_count,
        )));
    }

    if prefill_intent(prompt) || request.target_platform_name.is_some() {
        let platform = detect_platform(prompt, request.target_platform_name.as_deref());
        return prefill_console_response(
            session,
            request,
            probe.status,
            &preview,
            redacted_count,
            platform,
        )
        .map(ConsoleTurnPlan::Ready);
    }

    // 自然语言 Agent 推理（Wave R4-8 / WO-AG-01 P0-3 / P0-4）：
    // 1) 阶段 1 只做路由决策 + 预备（不发起 AI 推理 HTTP、不写 ai_sessions 行）；
    // 2) 默认 Provider 为 L2 云模型且 route_mode=local（本地零出境）时硬阻断，回退本机 Ollama / 确定性模板；
    // 3) 其余情形保持原路由：默认 Provider → L1 Ollama 回环 → 确定性模板。
    let now_ms = now_millis();
    let local_zero_egress = route_mode_is_local_zero_egress(request.route_mode.as_deref());
    let mut route_note: Option<String> = None;
    if let Ok(Some(default_provider)) =
        crate::core::storage::sqlcipher::repo::ai_provider::get_default_ai_provider(&session.db)
    {
        if local_zero_egress
            && !crate::core::ai_provider::is_l1_loopback_provider(
                default_provider.protocol,
                &default_provider.base_url,
            )
        {
            // P0-4：本地零出境模式下，非 L1 回环 Provider 一律不预备、不出网，仅留痕。
            route_note = Some(format!(
                "00 ROUTE local_zero_egress=1 blocked_cloud_provider={}",
                default_provider.name
            ));
        } else {
            if local_zero_egress {
                route_note = Some(format!(
                    "00 ROUTE local_zero_egress=1 allowed_local_provider={} tier=L1_LOOPBACK",
                    default_provider.name
                ));
            }
            let safe_ctx = build_safe_vault_context_summary(session);
            // P0-3：阶段 1 只预备（不写 ai_sessions 行，session_id 留空），正式推理搬到锁外阶段 2。
            match crate::core::ai_provider::prepare_provider_invocation(
                session,
                &default_provider,
                &safe_ctx,
                prompt,
                None,
                now_ms,
            ) {
                Ok(prepared) => {
                    return Ok(ConsoleTurnPlan::Provider {
                        prepared,
                        prompt: prompt.to_string(),
                        probe_status: probe.status,
                        preview,
                        redacted_count,
                        now_ms,
                        route_note,
                    });
                }
                Err(err)
                    if matches!(
                        err.detail.as_deref(),
                        Some("PRIVACY_MASK_BLOCKED")
                            | Some("AI_DAILY_TOKEN_LIMIT_EXCEEDED")
                            | Some("OLLAMA_CLOUD_MODEL_BLOCKED")
                    ) =>
                {
                    let code_tag = err.detail.as_deref().unwrap_or("BLOCKED");
                    let mut trace_steps = vec![
                        format!(
                            "01 PROVIDER name={} protocol={}",
                            default_provider.name,
                            default_provider.protocol.as_str()
                        ),
                        format!("02 GUARD blocked={code_tag}"),
                    ];
                    if let Some(note) = route_note.take() {
                        trace_steps.insert(0, note);
                    }
                    return Ok(ConsoleTurnPlan::Ready(ConsoleRunResponse {
                        schema_version: "v1".to_string(),
                        action: ConsoleActionKind::PreflightGuidance,
                        degrade_tier: ConsoleDegradeTier::Refused,
                        ollama_status: probe.status,
                        redacted_count,
                        airgap_payload_preview: preview,
                        trace_steps,
                        summary: format!("[{code_tag}] {}", err.message),
                        diffs: Vec::new(),
                        can_inject: false,
                    }));
                }
                Err(_) => {
                    // 默认 Provider 预备阶段暂不可用（如凭据缺失/端点非法）：平滑回退至 L1 Ollama 回环或确定性模板。
                }
            }
        }
    } else if local_zero_egress {
        route_note = Some("00 ROUTE local_zero_egress=1 blocked_cloud_provider=none".to_string());
    }

    // 自然语言本地 Agent 推理（阶段 2 锁外执行）：仅当 127.0.0.1 Ollama 探活在线时交给阶段 2 发起脱敏 /api/chat；
    // 离线则由 console_deterministic_tail 在阶段 1 直接给出确定性提示。
    if probe.status == OllamaProbeStatus::Online {
        let safe_ctx = build_safe_vault_context_summary(session);
        let active_otps = airlock::collect_active_mail_otps(session, now_ms);
        return Ok(ConsoleTurnPlan::Ollama {
            ollama_port,
            safe_ctx,
            prompt: prompt.to_string(),
            active_otps,
            probe_status: probe.status,
            preview,
            redacted_count,
            now_ms,
            route_note,
        });
    }

    let mut response = console_deterministic_tail(probe.status, prompt, preview, redacted_count);
    prepend_route_note(&mut response, route_note.as_deref());
    Ok(ConsoleTurnPlan::Ready(response))
}

/// WO-AG-01 P0-3：控制台三段式「阶段 2（无锁后台执行）」。
/// 只做实际推理 I/O（默认 Provider 协议请求 / 本地 Ollama /api/chat），不接触 `VaultSession` 与会话锁。
pub(crate) fn execute_console_turn(plan: ConsoleTurnPlan) -> ExecutedConsoleTurn {
    match plan {
        ConsoleTurnPlan::Ready(response) => ExecutedConsoleTurn::Ready(response),
        ConsoleTurnPlan::Provider {
            prepared,
            prompt,
            probe_status,
            preview,
            redacted_count,
            now_ms,
            route_note,
        } => {
            let executed = crate::core::ai_provider::execute_prepared_invocation(prepared);
            ExecutedConsoleTurn::Provider {
                executed,
                prompt,
                probe_status,
                preview,
                redacted_count,
                now_ms,
                route_note,
            }
        }
        ConsoleTurnPlan::Ollama {
            ollama_port,
            safe_ctx,
            prompt,
            active_otps,
            probe_status,
            preview,
            redacted_count,
            now_ms,
            route_note,
        } => {
            let chat = ollama::chat_ollama_sanitized_on_port(
                ollama_port,
                &safe_ctx,
                &prompt,
                &active_otps,
                &[] as &[&str],
                None,
            );
            ExecutedConsoleTurn::Ollama {
                chat,
                probe_status,
                preview,
                redacted_count,
                now_ms,
                prompt,
                route_note,
            }
        }
    }
}

/// WO-AG-01 P0-3：控制台三段式「阶段 3（短持锁提交）」。
/// 仅在调用方已通过 `with_session_epoch_checked` 核验 `session_epoch` 后调用；负责恢复
/// `ai_sessions` / `ai_messages` / `ai_traces` 写入并组装与原同步路径一致的响应。
/// 时间戳统一使用阶段 1 捕获并随 plan/executed 携带的 `now_ms`，保证各写入时间一致。
pub(crate) fn finalize_console_turn(
    session: &mut VaultSession,
    executed: ExecutedConsoleTurn,
) -> Result<ConsoleRunResponse, crate::ipc::IpcError> {
    use crate::core::storage::sqlcipher::repo::ai_provider as repo_ai;
    match executed {
        ExecutedConsoleTurn::Ready(response) => Ok(response),
        ExecutedConsoleTurn::Provider {
            executed,
            prompt,
            probe_status,
            preview,
            redacted_count,
            now_ms,
            route_note,
        } => {
            let provider_id = executed.provider.id.clone();
            let provider_name = executed.provider.name.clone();
            let protocol = executed.provider.protocol.as_str();
            let model_id = executed.provider.model_id.clone();
            // 阶段 3 才创建/触碰 ai_sessions 行（阶段 1 不落库）；sid 回填进 executed 供 Trace 关联。
            let sid = repo_ai::create_or_touch_ai_session(
                &session.db,
                None,
                &preview,
                Some(&provider_id),
                Some(&model_id),
                now_ms,
            )
            .ok();
            let mut executed = executed;
            executed.session_id = sid.clone();
            match crate::core::ai_provider::finalize_ai_invocation(session, executed, now_ms) {
                Ok(chat) => {
                    let total_redacted = redacted_count.max(chat.airlock_redacted_count);
                    if let Some(sid) = sid.as_deref() {
                        let _ = repo_ai::append_sanitized_ai_message(
                            &session.db,
                            sid,
                            "user",
                            &chat.sanitized_prompt,
                            total_redacted,
                            now_ms,
                        );
                        let _ = repo_ai::append_sanitized_ai_message(
                            &session.db,
                            sid,
                            "assistant",
                            &chat.text,
                            0,
                            now_ms + 1,
                        );
                    }
                    let mut trace_steps = Vec::new();
                    if let Some(note) = route_note.as_deref() {
                        trace_steps.push(note.to_string());
                    }
                    trace_steps.push(format!(
                        "01 PROVIDER name={} protocol={} tier={}",
                        provider_name, protocol, chat.route_tier
                    ));
                    trace_steps.push(format!("02 REDACT blocked={total_redacted}"));
                    trace_steps.push(format!(
                        "03 INFER model={} latency={}ms tokens={}({}+{}) cred_fp={}",
                        chat.model_id,
                        chat.latency_ms,
                        chat.total_tokens,
                        chat.prompt_tokens,
                        chat.completion_tokens,
                        chat.cred_sha256_prefix.as_deref().unwrap_or("none")
                    ));
                    for line in chat.text.lines().filter(|l| !l.trim().is_empty()).take(10) {
                        trace_steps.push(format!("04 REPLY {}", line.trim()));
                    }
                    Ok(ConsoleRunResponse {
                        schema_version: "v1".to_string(),
                        action: ConsoleActionKind::PreflightGuidance,
                        degrade_tier: ConsoleDegradeTier::LocalRules,
                        ollama_status: probe_status,
                        redacted_count: total_redacted,
                        airgap_payload_preview: preview,
                        trace_steps,
                        summary: format!(
                            "[{} · {} · Airlock 脱敏 {total_redacted} 处] {}",
                            provider_name, chat.model_id, chat.text
                        ),
                        diffs: Vec::new(),
                        can_inject: false,
                    })
                }
                Err(err) => {
                    // Provider 推理失败（网络/解析/鉴权）：优雅降级至确定性尾链并留痕。
                    let mut response =
                        console_deterministic_tail(probe_status, &prompt, preview, redacted_count);
                    prepend_route_note(&mut response, route_note.as_deref());
                    response
                        .trace_steps
                        .push(format!("05 PROVIDER_FALLBACK error={}", err.message));
                    Ok(response)
                }
            }
        }
        ExecutedConsoleTurn::Ollama {
            chat,
            probe_status,
            preview,
            redacted_count,
            now_ms,
            prompt,
            route_note,
        } => {
            if chat.online {
                if let Some(reply) = chat.reply.as_deref() {
                    let model_label = chat.model.as_deref().unwrap_or("ollama-local");
                    let total_redacted = redacted_count.max(chat.redacted_count);
                    if let Ok(sid) = repo_ai::create_or_touch_ai_session(
                        &session.db,
                        None,
                        &preview,
                        None,
                        Some(model_label),
                        now_ms,
                    ) {
                        let _ = repo_ai::append_sanitized_ai_message(
                            &session.db,
                            &sid,
                            "user",
                            &preview,
                            total_redacted,
                            now_ms,
                        );
                        let _ = repo_ai::append_sanitized_ai_message(
                            &session.db,
                            &sid,
                            "assistant",
                            reply,
                            0,
                            now_ms + 1,
                        );
                        let _ = repo_ai::insert_ai_trace(
                            &session.db,
                            &repo_ai::NewAiTrace {
                                session_id: Some(&sid),
                                provider_id: None,
                                protocol: "ollama_native",
                                model_id: model_label,
                                route_tier: "L1_LOOPBACK",
                                outcome: "ok",
                                prompt_tokens: 0,
                                completion_tokens: 0,
                                total_tokens: 0,
                                latency_ms: chat.latency_ms,
                                cred_sha256_prefix: None,
                                airlock_redacted_count: total_redacted,
                                detail: "L1 Ollama 回环推理完成",
                                created_at: now_ms,
                            },
                        );
                    }
                    let mut trace_steps = Vec::new();
                    if let Some(note) = route_note.as_deref() {
                        trace_steps.push(note.to_string());
                    }
                    trace_steps.push(format!("01 PROBE ollama={probe_status:?}"));
                    trace_steps.push(format!("02 REDACT blocked={total_redacted}"));
                    trace_steps.push(format!(
                        "03 OLLAMA model={} latency={}ms airlock_redacted={}",
                        model_label, chat.latency_ms, total_redacted
                    ));
                    for line in reply.lines().filter(|l| !l.trim().is_empty()).take(10) {
                        trace_steps.push(format!("04 REPLY {}", line.trim()));
                    }
                    return Ok(ConsoleRunResponse {
                        schema_version: "v1".to_string(),
                        action: ConsoleActionKind::PreflightGuidance,
                        degrade_tier: ConsoleDegradeTier::LocalRules,
                        ollama_status: probe_status,
                        redacted_count: total_redacted,
                        airgap_payload_preview: preview,
                        trace_steps,
                        summary: format!(
                            "[本地模型 {model_label} · Airlock 脱敏 {total_redacted} 处] {reply}"
                        ),
                        diffs: Vec::new(),
                        can_inject: false,
                    });
                }
            }
            let mut response =
                console_deterministic_tail(probe_status, &prompt, preview, redacted_count);
            prepend_route_note(&mut response, route_note.as_deref());
            Ok(response)
        }
    }
}

/// 仅测试用同步兼容入口（prepare → execute → finalize 串联）；生产路径必须走命令层三段式，
/// `#[cfg(test)]` 门禁保证正式产物无法在持锁状态下直接调用本函数。
#[cfg(test)]
pub fn run_console_command(
    session: &mut VaultSession,
    request: &ConsoleRunRequest,
) -> Result<ConsoleRunResponse, crate::ipc::IpcError> {
    run_console_command_with_ollama_port(session, request, ollama::DEFAULT_OLLAMA_PORT)
}

/// 仅测试用：可注入 Ollama 端口的同步兼容入口（同样经阶段化构建块，共享 P0-4 本地路由语义）。
#[cfg(test)]
pub(crate) fn run_console_command_with_ollama_port(
    session: &mut VaultSession,
    request: &ConsoleRunRequest,
    ollama_port: u16,
) -> Result<ConsoleRunResponse, crate::ipc::IpcError> {
    let executed = match prepare_console_turn(session, request, ollama_port)? {
        ConsoleTurnPlan::Ready(response) => return Ok(response),
        plan => execute_console_turn(plan),
    };
    finalize_console_turn(session, executed)
}

// ---------------------------------------------------------------------------
// Wave R4-14 · L1 多步编排死循环熔断器与 Schema 缺参自纠护栏
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1BreakerReason {
    DuplicateToolCallLoop {
        tool_name: String,
        args_hash: String,
    },
    ConsecutiveSchemaFailures {
        count: u32,
        last_error: String,
    },
    MaxStepsReached {
        max_steps: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1StepDirective {
    Execute {
        tool_name: String,
        args_hash: String,
    },
    FeedSchemaCorrection {
        feedback: String,
    },
    CircuitBreak {
        reason: L1BreakerReason,
        gathered_summary: String,
        user_guidance: String,
    },
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum L1ModelAction {
    ToolCall { tool_name: String, args: Value },
    FinalAnswer(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1ToolError {
    SchemaInvalid(String),
    ExecutionFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1OrchestrationOutcome {
    pub steps_executed: usize,
    pub breaker: Option<L1BreakerReason>,
    pub final_reply: Option<String>,
    pub gathered_summary: String,
    pub user_guidance: Option<String>,
    pub trace: Vec<String>,
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted_keys: Vec<&String> = map.keys().collect();
            sorted_keys.sort();
            let mut out = serde_json::Map::with_capacity(map.len());
            for key in sorted_keys {
                if let Some(v) = map.get(key) {
                    out.insert(key.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// 计算 `(tool_name, sha256(canonical_args_json))` 确定性调用签名（忽略对象键顺序差异）。
pub fn compute_l1_tool_call_signature(tool_name: &str, args: &Value) -> (String, String) {
    use sha2::{Digest, Sha256};

    let normalized_name = tool_name.trim().to_string();
    let canonical = serde_json::to_string(&canonicalize_json(args)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    (normalized_name, hex)
}

#[derive(Debug, Clone, Default)]
pub struct L1OrchestrationGuard {
    last_call_sig: Option<(String, String)>,
    consecutive_identical_calls: u32,
    consecutive_schema_failures: u32,
    schema_self_correction_sent: bool,
    gathered_readonly_results: Vec<String>,
}

impl L1OrchestrationGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn summarize_gathered(&self) -> String {
        if self.gathered_readonly_results.is_empty() {
            "暂无已收集的只读中间结果".to_string()
        } else {
            self.gathered_readonly_results.join(" | ")
        }
    }

    pub fn record_readonly_result(&mut self, summary: impl Into<String>) {
        self.consecutive_schema_failures = 0;
        self.schema_self_correction_sent = false;
        let text = summary.into();
        if !text.trim().is_empty() {
            self.gathered_readonly_results.push(text);
        }
    }

    /// 每次工具调用前检核：连续 2 次相同 `(tool_name, args_hash)` 立即触发死循环熔断。
    pub fn before_tool_call(&mut self, tool_name: &str, args: &Value) -> L1StepDirective {
        let (name, args_hash) = compute_l1_tool_call_signature(tool_name, args);
        if self.last_call_sig.as_ref() == Some(&(name.clone(), args_hash.clone())) {
            self.consecutive_identical_calls = self.consecutive_identical_calls.saturating_add(1);
            if self.consecutive_identical_calls >= 2 {
                let gathered_summary = self.summarize_gathered();
                let short_hash = args_hash[..12.min(args_hash.len())].to_string();
                return L1StepDirective::CircuitBreak {
                    reason: L1BreakerReason::DuplicateToolCallLoop {
                        tool_name: name.clone(),
                        args_hash,
                    },
                    gathered_summary: gathered_summary.clone(),
                    user_guidance: format!(
                        "检测到连续重复调用 `{name}` (args_hash={short_hash})，已触发死循环熔断并返回已收集只读结果：{gathered_summary}"
                    ),
                };
            }
        } else {
            self.last_call_sig = Some((name.clone(), args_hash.clone()));
            self.consecutive_identical_calls = 1;
        }
        L1StepDirective::Execute {
            tool_name: name,
            args_hash,
        }
    }

    /// 工具参数 Schema 校验失败处理：首次回喂精简缺参/类型错误提示自纠；连续 3 次失败立即熔断交由用户。
    pub fn on_schema_validation_error(
        &mut self,
        tool_name: &str,
        missing_or_invalid: &str,
    ) -> L1StepDirective {
        self.consecutive_schema_failures = self.consecutive_schema_failures.saturating_add(1);
        if self.consecutive_schema_failures >= 3 {
            let gathered_summary = self.summarize_gathered();
            return L1StepDirective::CircuitBreak {
                reason: L1BreakerReason::ConsecutiveSchemaFailures {
                    count: self.consecutive_schema_failures,
                    last_error: missing_or_invalid.to_string(),
                },
                gathered_summary,
                user_guidance: format!(
                    "模型连续 {} 次调用 `{tool_name}` 触发参数 Schema 校验失败（{missing_or_invalid}），已熔断退出；请补充缺失参数或改用结构化斜杠命令。",
                    self.consecutive_schema_failures
                ),
            };
        }

        if !self.schema_self_correction_sent {
            self.schema_self_correction_sent = true;
            return L1StepDirective::FeedSchemaCorrection {
                feedback: format!(
                    "工具 `{tool_name}` 输入 Schema 校验失败：{missing_or_invalid}。请仅补齐缺失字段或修正字段类型后重试一次。"
                ),
            };
        }

        L1StepDirective::FeedSchemaCorrection {
            feedback: format!(
                "工具 `{tool_name}` 参数仍不符合 Schema：{missing_or_invalid}。若下一次仍失败将触发熔断并交由用户处理。"
            ),
        }
    }
}

/// 运行受熔断器保护的 L1 多步编排循环（支持死循环熔断与 Schema 缺参自纠/3 次熔断）。
#[allow(dead_code)]
pub fn run_l1_orchestration_loop<FStep, FExec>(
    max_steps: usize,
    mut next_model_action: FStep,
    mut execute_tool: FExec,
) -> L1OrchestrationOutcome
where
    FStep: FnMut(usize, Option<&str>) -> L1ModelAction,
    FExec: FnMut(&str, &Value) -> Result<String, L1ToolError>,
{
    let cap = max_steps.max(1);
    let mut guard = L1OrchestrationGuard::new();
    let mut feedback: Option<String> = None;
    let mut trace = Vec::new();
    let mut steps_executed = 0usize;

    for step in 1..=cap {
        steps_executed = step;
        match next_model_action(step, feedback.take().as_deref()) {
            L1ModelAction::FinalAnswer(reply) => {
                trace.push(format!("STEP {step:02} FINAL_ANSWER"));
                return L1OrchestrationOutcome {
                    steps_executed,
                    breaker: None,
                    final_reply: Some(reply),
                    gathered_summary: guard.summarize_gathered(),
                    user_guidance: None,
                    trace,
                };
            }
            L1ModelAction::ToolCall { tool_name, args } => {
                match guard.before_tool_call(&tool_name, &args) {
                    L1StepDirective::CircuitBreak {
                        reason,
                        gathered_summary,
                        user_guidance,
                    } => {
                        trace.push(format!("STEP {step:02} CIRCUIT_BREAK duplicate={tool_name}"));
                        return L1OrchestrationOutcome {
                            steps_executed,
                            breaker: Some(reason),
                            final_reply: None,
                            gathered_summary,
                            user_guidance: Some(user_guidance),
                            trace,
                        };
                    }
                    L1StepDirective::Execute {
                        tool_name: name,
                        args_hash,
                    } => {
                        let short_hash = &args_hash[..12.min(args_hash.len())];
                        match execute_tool(&name, &args) {
                            Ok(result_summary) => {
                                trace.push(format!(
                                    "STEP {step:02} TOOL_OK name={name} hash={short_hash}"
                                ));
                                guard.record_readonly_result(result_summary);
                            }
                            Err(L1ToolError::SchemaInvalid(err_msg)) => {
                                // 参数校验未通过的调用不计为合法重复工具调用基线，允许模型修正同一工具。
                                guard.last_call_sig = None;
                                guard.consecutive_identical_calls = 0;
                                match guard.on_schema_validation_error(&name, &err_msg) {
                                    L1StepDirective::FeedSchemaCorrection { feedback: fb } => {
                                        trace.push(format!(
                                            "STEP {step:02} SCHEMA_RETRY name={name} count={}",
                                            guard.consecutive_schema_failures
                                        ));
                                        feedback = Some(fb);
                                    }
                                    L1StepDirective::CircuitBreak {
                                        reason,
                                        gathered_summary,
                                        user_guidance,
                                    } => {
                                        trace.push(format!(
                                            "STEP {step:02} CIRCUIT_BREAK schema_failures={}",
                                            guard.consecutive_schema_failures
                                        ));
                                        return L1OrchestrationOutcome {
                                            steps_executed,
                                            breaker: Some(reason),
                                            final_reply: None,
                                            gathered_summary,
                                            user_guidance: Some(user_guidance),
                                            trace,
                                        };
                                    }
                                    L1StepDirective::Execute { .. } => {}
                                }
                            }
                            Err(L1ToolError::ExecutionFailed(err_msg)) => {
                                trace.push(format!("STEP {step:02} TOOL_ERR name={name}"));
                                feedback = Some(format!("工具 `{name}` 执行失败：{err_msg}"));
                            }
                        }
                    }
                    L1StepDirective::FeedSchemaCorrection { feedback: fb } => {
                        feedback = Some(fb);
                    }
                }
            }
        }
    }

    let gathered_summary = guard.summarize_gathered();
    trace.push(format!("MAX_STEPS reached={cap}"));
    L1OrchestrationOutcome {
        steps_executed,
        breaker: Some(L1BreakerReason::MaxStepsReached { max_steps: cap }),
        final_reply: None,
        gathered_summary: gathered_summary.clone(),
        user_guidance: Some(format!(
            "已达到最大编排步数上限（{cap}），返回当前已收集只读结果：{gathered_summary}"
        )),
        trace,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod r4_14_orchestration_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn l1_circuit_breaker_trips_on_two_consecutive_identical_calls() {
        let mut exec_count = 0usize;
        let outcome = run_l1_orchestration_loop(
            6,
            |step, _fb| match step {
                1 => L1ModelAction::ToolCall {
                    tool_name: "vault.query".to_string(),
                    args: json!({ "mode": "audit", "limit": 5 }),
                },
                // 键顺序不同但规范化 JSON 哈希一致，须在第 2 步立即触发死循环熔断
                _ => L1ModelAction::ToolCall {
                    tool_name: "vault.query".to_string(),
                    args: json!({ "limit": 5, "mode": "audit" }),
                },
            },
            |_name, _args| {
                exec_count += 1;
                Ok("audit_score=92".to_string())
            },
        );

        assert_eq!(exec_count, 1, "second identical call must be blocked before execution");
        assert_eq!(outcome.steps_executed, 2);
        assert!(matches!(
            outcome.breaker,
            Some(L1BreakerReason::DuplicateToolCallLoop { ref tool_name, .. }) if tool_name == "vault.query"
        ));
        assert!(outcome.gathered_summary.contains("audit_score=92"));
        assert!(outcome
            .user_guidance
            .as_deref()
            .unwrap_or_default()
            .contains("死循环熔断"));
    }

    #[test]
    fn l1_schema_error_feeds_correction_and_trips_on_three_consecutive_failures() {
        let mut feedbacks: Vec<String> = Vec::new();
        let outcome = run_l1_orchestration_loop(
            6,
            |_step, fb| {
                if let Some(msg) = fb {
                    feedbacks.push(msg.to_string());
                }
                L1ModelAction::ToolCall {
                    tool_name: "vault.query".to_string(),
                    args: json!({ "limit": "bad_type" }),
                }
            },
            |_name, _args| Err(L1ToolError::SchemaInvalid("missing required field: mode".to_string())),
        );

        assert_eq!(outcome.steps_executed, 3, "must exit deterministically on 3rd failure");
        assert_eq!(feedbacks.len(), 2, "must feed correction after failure 1 and 2");
        assert!(feedbacks[0].contains("missing required field: mode"));
        assert!(matches!(
            outcome.breaker,
            Some(L1BreakerReason::ConsecutiveSchemaFailures { count: 3, .. })
        ));
        assert!(outcome
            .user_guidance
            .as_deref()
            .unwrap_or_default()
            .contains("missing required field: mode"));
    }

    #[test]
    fn l1_schema_error_recovers_after_single_self_correction() {
        let outcome = run_l1_orchestration_loop(
            5,
            |step, fb| match step {
                1 => L1ModelAction::ToolCall {
                    tool_name: "vault.query".to_string(),
                    args: json!({}),
                },
                2 => {
                    assert!(fb.is_some(), "step 2 should receive schema correction feedback");
                    L1ModelAction::ToolCall {
                        tool_name: "vault.query".to_string(),
                        args: json!({ "mode": "billing" }),
                    }
                }
                _ => L1ModelAction::FinalAnswer("本月续费汇总完成".to_string()),
            },
            |_name, args| {
                if args.get("mode").and_then(Value::as_str).is_none() {
                    Err(L1ToolError::SchemaInvalid("missing required field: mode".to_string()))
                } else {
                    Ok("billing_items=3".to_string())
                }
            },
        );

        assert_eq!(outcome.breaker, None);
        assert_eq!(outcome.steps_executed, 3);
        assert_eq!(outcome.final_reply.as_deref(), Some("本月续费汇总完成"));
        assert!(outcome.gathered_summary.contains("billing_items=3"));
    }
}
