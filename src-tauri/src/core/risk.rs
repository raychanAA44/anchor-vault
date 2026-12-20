//! CH-02 §2.4 / CH-05 §5.2：确定性风险传导、注册预检评分与图谱风险投影。
//!
//! 本模块是风险规则的唯一实现源：
//! * `RiskWorld` 一次性从 SQLCipher 读取非归档实体、边、分组与 IP 快照；
//! * 七类资产特征键（地址指纹 / 银行卡 / 邮箱 / 手机 / CIDR / SSH 指纹 / 浏览器容器）
//!   构成确定性关联闭包；
//! * `propagate` 同时服务 `compute_risk_propagation`、`preflight_score` 与
//!   `project_graph`，禁止重复实现第二套传导逻辑；
//! * 所有计算只读内存快照，不开启写锁、不发起任何网络请求。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::types::Type;
use rusqlite::{Connection, Row};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::core::entities::{
    Edge, EdgeMetadata, EdgeRelation, EmailAttributes, Entity, EntityAttributes, EntityType, Group,
    IpSnapshot, IpSource, NetworkType, RiskPropagation, RiskSourceStatus, RiskStatus,
};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    GraphNodeRiskState, GraphProjectionEdge, GraphProjectionGroup, GraphProjectionNode,
    GraphProjectionResponse, IpcError, OverviewConflictItem, PreflightCandidateScore,
    PreflightScoreRequest, PreflightScoreResponse, RiskPropagationReport, RiskSeverityTier,
};
use crate::runtime::AdjacencyIndex;

/// 分数梯队阈值：重复平台 / 受风险传导直接进入 `Err`。
const TIER_ERR_SCORE: u8 = 80;
const TIER_WARN_SCORE: u8 = 28;

const CONFLICT_WEIGHT: f64 = 0.45;
const SHADOW_WEIGHT: f64 = 0.2;

// ---------------------------------------------------------------------------
// 特征键与风险世界快照
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RiskCategory {
    /// 直接边关联。
    Direct,
    /// 标准化地址指纹 / billing_address_id 指向的地址。
    Address,
    /// 银行卡实体。
    Card,
    /// 邮箱实体 / 注册邮箱 / 恢复邮箱。
    Email,
    /// 手机实体 / 恢复手机。
    Phone,
    /// `/24` IPv4 或 `/48` IPv6 子网。
    Cidr,
    /// SSH 公钥指纹。
    Ssh,
    /// 浏览器容器。
    Container,
}

impl RiskCategory {
    fn weight(self) -> f64 {
        match self {
            Self::Direct => 1.0,
            Self::Address => 0.9,
            Self::Card => 0.85,
            Self::Email => 0.8,
            Self::Phone => 0.75,
            Self::Cidr => 0.7,
            Self::Ssh => 0.65,
            Self::Container => 0.6,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Direct => "直接关联",
            Self::Address => "同地址指纹",
            Self::Card => "同银行卡",
            Self::Email => "同邮箱",
            Self::Phone => "同手机号",
            Self::Cidr => "同 /24 网段",
            Self::Ssh => "同 SSH 指纹",
            Self::Container => "同浏览器容器",
        }
    }

    /// 总览冲突源使用的稳定分类代码。
    fn code(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Address => "address",
            Self::Card => "card",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Cidr => "cidr",
            Self::Ssh => "ssh",
            Self::Container => "container",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RiskKey {
    category: RiskCategory,
    value: String,
}

impl RiskKey {
    fn new(category: RiskCategory, value: impl Into<String>) -> Self {
        Self {
            category,
            value: value.into(),
        }
    }

    fn is_implicit(&self) -> bool {
        match self.category {
            RiskCategory::Address
            | RiskCategory::Cidr
            | RiskCategory::Ssh
            | RiskCategory::Container
            | RiskCategory::Email
            | RiskCategory::Phone => true,
            RiskCategory::Direct | RiskCategory::Card => false,
        }
    }
}

#[derive(Debug, Clone)]
struct Taint {
    source_id: String,
    source_status: RiskSourceStatus,
    weight: f64,
    reason: String,
}

#[derive(Debug, Default)]
struct Propagation {
    /// entity_id -> 影响它的风险源（按源 ID 排序）。
    taints: HashMap<String, Vec<Taint>>,
    /// 被传导污染的非源实体集合。
    affected: BTreeSet<String>,
}

struct RiskWorld {
    entities: Vec<Entity>,
    by_id: HashMap<String, Entity>,
    edges: Vec<Edge>,
    groups: Vec<Group>,
    group_by_id: HashMap<String, Group>,
    memberships: HashMap<String, Vec<String>>,
    ip_by_id: HashMap<String, IpSnapshot>,
    closure_keys: HashMap<String, BTreeSet<RiskKey>>,
    neighbors: HashMap<String, BTreeSet<String>>,
}

impl RiskWorld {
    fn groups_of(&self, entity_id: &str) -> &[String] {
        self.memberships
            .get(entity_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn group_is_isolation(&self, group_id: &str) -> bool {
        self.group_by_id
            .get(group_id)
            .is_some_and(|group| group.cross_group_isolation)
    }

    fn either_group_isolation(&self, left: &[String], right: &[String]) -> bool {
        left.iter().any(|id| self.group_is_isolation(id))
            || right.iter().any(|id| self.group_is_isolation(id))
    }

    fn groups_disjoint(&self, left: &[String], right: &[String]) -> bool {
        !left.is_empty()
            && !right.is_empty()
            && left.iter().all(|id| !right.contains(id))
    }

    fn keys_of(&self, entity_id: &str) -> &BTreeSet<RiskKey> {
        static EMPTY: std::sync::OnceLock<BTreeSet<RiskKey>> = std::sync::OnceLock::new();
        self.closure_keys
            .get(entity_id)
            .unwrap_or_else(|| EMPTY.get_or_init(BTreeSet::new))
    }

    /// 总览冲突源唯一装载入口：复用与风险传导完全相同的世界快照与特征闭包。
    fn load_from_conn(conn: &Connection) -> Result<Self, IpcError> {
        load_world_in_conn(conn)
    }

    fn shares_implicit(&self, left: &str, right: &str) -> bool {
        let left_keys = self.keys_of(left);
        let right_keys = self.keys_of(right);
        left_keys
            .iter()
            .filter(|key| key.is_implicit())
            .any(|key| right_keys.contains(key))
    }

    fn cross_group_conflict(&self, entity_id: &str) -> bool {
        let own_groups = self.groups_of(entity_id);
        if own_groups.is_empty() {
            return false;
        }
        for edge in &self.edges {
            let other = if edge.from_entity_id == entity_id {
                &edge.to_entity_id
            } else if edge.to_entity_id == entity_id {
                &edge.from_entity_id
            } else {
                continue;
            };
            let other_groups = self.groups_of(other);
            if self.groups_disjoint(own_groups, other_groups)
                && self.either_group_isolation(own_groups, other_groups)
            {
                return true;
            }
        }
        for other in &self.entities {
            if other.id == entity_id {
                continue;
            }
            let other_groups = self.groups_of(&other.id);
            if !self.groups_disjoint(own_groups, other_groups)
                || !self.either_group_isolation(own_groups, other_groups)
            {
                continue;
            }
            if self
                .keys_of(entity_id)
                .iter()
                .any(|key| self.keys_of(&other.id).contains(key))
            {
                return true;
            }
        }
        false
    }

    /// 与目标实体共享隐性特征、但不在同一分组的实体数。
    fn implicit_link_ids(&self, entity_id: &str, target_group: Option<&str>) -> Vec<String> {
        let own_groups = self.groups_of(entity_id);
        let mut found = BTreeSet::new();
        for other in &self.entities {
            if other.id == entity_id {
                continue;
            }
            if !self.shares_implicit(entity_id, &other.id) {
                continue;
            }
            let other_groups = self.groups_of(&other.id);
            let outside_group = match target_group {
                Some(group_id) => !other_groups.iter().any(|id| id == group_id),
                None => {
                    if own_groups.is_empty() {
                        true
                    } else {
                        own_groups.iter().all(|id| !other_groups.contains(id))
                    }
                }
            };
            if outside_group {
                found.insert(other.id.clone());
            }
        }
        found.into_iter().collect()
    }
}

// ---------------------------------------------------------------------------
// 加载与列映射
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_enum<T: DeserializeOwned>(raw: String, index: usize) -> rusqlite::Result<T> {
    serde_json::from_value(Value::String(raw))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(err)))
}

fn parse_json<T: DeserializeOwned>(raw: String, index: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(err)))
}

fn parse_optional_json<T: DeserializeOwned>(
    raw: Option<String>,
    index: usize,
) -> rusqlite::Result<Option<T>> {
    match raw {
        None => Ok(None),
        Some(text) => parse_json(text, index).map(Some),
    }
}

fn map_entity(
    row: &Row<'_>,
    memberships: &HashMap<String, Vec<String>>,
) -> rusqlite::Result<Entity> {
    let id: String = row.get(0)?;
    let entity_type: EntityType = parse_enum(row.get(1)?, 1)?;
    let status: RiskStatus = parse_enum(row.get(4)?, 4)?;
    Ok(Entity {
        id: id.clone(),
        entity_type,
        display_name: row.get(2)?,
        region_code: row.get(3)?,
        group_ids: memberships.get(&id).cloned().unwrap_or_default(),
        status,
        risk_propagation: parse_json(row.get(6)?, 6)?,
        tags: parse_json(row.get(7)?, 7)?,
        attributes: parse_json(row.get(5)?, 5)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        archived_at: row.get(10)?,
    })
}

fn map_edge(row: &Row<'_>) -> rusqlite::Result<Edge> {
    let relation: EdgeRelation = parse_enum(row.get(3)?, 3)?;
    let metadata_json: String = row.get(7)?;
    let metadata: Option<EdgeMetadata> = {
        let parsed: Option<EdgeMetadata> = parse_optional_json(Some(metadata_json), 7)?;
        parsed.filter(|meta| {
            meta.registration_at.is_some()
                || meta.note.is_some()
                || meta.weight.is_some()
                || meta.source.is_some()
        })
    };
    Ok(Edge {
        id: row.get(0)?,
        from_entity_id: row.get(1)?,
        to_entity_id: row.get(2)?,
        relation,
        group_id: row.get(4)?,
        first_seen_at: row.get(5)?,
        last_seen_at: row.get(6)?,
        metadata,
        risk_propagation: parse_json(row.get(8)?, 8)?,
        created_at: row.get(9)?,
    })
}

fn map_group(row: &Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        id: row.get(0)?,
        name: row.get(1)?,
        cross_group_isolation: row.get::<_, i64>(2)? != 0,
        sort_order: row.get::<_, Option<i64>>(3)?.map(|value| value.max(0) as u64),
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn map_ip_snapshot(row: &Row<'_>) -> rusqlite::Result<IpSnapshot> {
    let network_type: NetworkType = parse_enum(row.get(5)?, 5)?;
    let source: IpSource = parse_enum(row.get(12)?, 12)?;
    Ok(IpSnapshot {
        id: row.get(0)?,
        exact_ip: row.get(1)?,
        cidr: row.get(2)?,
        asn: row.get(3)?,
        asn_org: row.get(4)?,
        network_type,
        risk_score: row.get::<_, i64>(6)?.clamp(0, 100) as u8,
        country_code: row.get(7)?,
        region_code: row.get(8)?,
        city: row.get(9)?,
        postal_code: row.get(10)?,
        captured_at: row.get(11)?,
        source,
        proxy_node_id: row.get(13)?,
        bound_platform_ids: parse_json(row.get(14)?, 14)?,
        bound_registration_draft_ids: parse_json(row.get(15)?, 15)?,
        created_at: row.get(16)?,
    })
}

fn load_memberships(conn: &Connection) -> Result<HashMap<String, Vec<String>>, IpcError> {
    let mut stmt = conn
        .prepare("SELECT entity_id, group_id FROM entity_groups ORDER BY entity_id, group_id;")
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let mut memberships: HashMap<String, Vec<String>> = HashMap::new();
    for row in rows {
        let (entity_id, group_id) = row.map_err(|err| IpcError::storage(err.to_string()))?;
        memberships.entry(entity_id).or_default().push(group_id);
    }
    Ok(memberships)
}

fn load_world(db: &SqlCipherDb) -> Result<RiskWorld, IpcError> {
    load_world_in_conn(db.conn())
}

fn load_world_scoped(
    db: &SqlCipherDb,
    locked_profile_id: Option<&str>,
) -> Result<RiskWorld, IpcError> {
    load_world_in_conn_scoped(db.conn(), locked_profile_id)
}

fn load_world_in_conn(conn: &Connection) -> Result<RiskWorld, IpcError> {
    load_world_in_conn_scoped(conn, None)
}

fn load_world_in_conn_scoped(
    conn: &Connection,
    locked_profile_id: Option<&str>,
) -> Result<RiskWorld, IpcError> {
    let mut memberships = load_memberships(conn)?;

    let mut entities = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, entity_type, display_name, region_code, status, attributes_json, \
                 risk_json, tags_json, created_at, updated_at, archived_at \
                 FROM entities WHERE status <> 'archived' \
                 AND (?1 IS NULL OR profile_id = ?1) ORDER BY id;",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![locked_profile_id], |row| {
                map_entity(row, &memberships)
            })
            .map_err(|err| IpcError::storage(err.to_string()))?;
        for row in rows {
            entities.push(row.map_err(|err| IpcError::storage(err.to_string()))?);
        }
    }

    let by_id: HashMap<String, Entity> = entities
        .iter()
        .map(|entity| (entity.id.clone(), entity.clone()))
        .collect();
    memberships.retain(|entity_id, _| by_id.contains_key(entity_id));
    let mut referenced_snapshot_ids: HashSet<String> = HashSet::new();
    if locked_profile_id.is_some() {
        for entity in &entities {
            if let EntityAttributes::PlatformAccount(platform) = &entity.attributes {
                if let Some(snapshot_id) = &platform.registration_ip_snapshot_id {
                    referenced_snapshot_ids.insert(snapshot_id.clone());
                }
            }
        }
    }

    let mut edges = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, \
                 last_seen_at, metadata_json, risk_json, created_at FROM edges ORDER BY id;",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map([], map_edge)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        for row in rows {
            let edge = row.map_err(|err| IpcError::storage(err.to_string()))?;
            if by_id.contains_key(&edge.from_entity_id) && by_id.contains_key(&edge.to_entity_id) {
                edges.push(edge);
            }
        }
    }

    let mut groups = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, cross_group_isolation, sort_order, created_at, updated_at \
                 FROM groups ORDER BY id;",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map([], map_group)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        for row in rows {
            groups.push(row.map_err(|err| IpcError::storage(err.to_string()))?);
        }
    }
    let group_by_id = groups
        .iter()
        .map(|group| (group.id.clone(), group.clone()))
        .collect();

    let mut ip_by_id = HashMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, exact_ip, cidr, asn, asn_org, network_type, risk_score, country_code, \
                 region_code, city, postal_code, captured_at, source, proxy_node_id, \
                 bound_platform_ids_json, bound_registration_draft_ids_json, created_at \
                 FROM ip_snapshots ORDER BY id;",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let rows = stmt
            .query_map([], map_ip_snapshot)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        for row in rows {
            let snapshot = row.map_err(|err| IpcError::storage(err.to_string()))?;
            if locked_profile_id.is_some() && !referenced_snapshot_ids.contains(&snapshot.id) {
                continue;
            }
            ip_by_id.insert(snapshot.id.clone(), snapshot);
        }
    }

    let mut world = RiskWorld {
        entities,
        by_id,
        edges,
        groups,
        group_by_id,
        memberships,
        ip_by_id,
        closure_keys: HashMap::new(),
        neighbors: HashMap::new(),
    };
    build_feature_keys(&mut world);
    Ok(world)
}

// ---------------------------------------------------------------------------
// 七类资产特征键
// ---------------------------------------------------------------------------

fn normalize_fingerprint(value: &str) -> String {
    value.trim().to_lowercase()
}

/// OpenSSH `SHA256:<Base64>` 指纹的 Base64 段大小写敏感，禁止小写化。
fn normalize_ssh_fingerprint(value: &str) -> String {
    value.trim().to_string()
}

fn normalize_email(value: &str) -> String {
    value.trim().to_lowercase()
}

fn normalize_phone(value: &str) -> String {
    let digits: String = value.chars().filter(|ch| ch.is_ascii_digit()).collect();
    digits
}

/// 标准化 IPv4 `/24` 或 IPv6 `/48`；无法识别时保留去空白的原始值。
fn normalize_cidr(value: &str) -> String {
    let raw = value.trim().to_lowercase();
    if raw.is_empty() {
        return raw;
    }
    if raw.contains('.') {
        let mut octets: Vec<&str> = raw
            .split('/')
            .next()
            .unwrap_or("")
            .split('.')
            .filter(|part| !part.is_empty())
            .collect();
        if octets.len() >= 3 {
            octets.truncate(3);
            return format!("{}.0/24", octets.join("."));
        }
        return raw;
    }
    let prefix = raw.split('/').next().unwrap_or("");
    let mut groups: Vec<String> = Vec::new();
    for part in prefix.split(':') {
        if part.is_empty() {
            continue;
        }
        groups.push(part.trim_start_matches('0').to_string());
        if groups.len() == 3 {
            break;
        }
    }
    if !groups.is_empty() && raw.contains(':') {
        while groups.len() < 3 {
            groups.push("0".to_string());
        }
        let normalized: Vec<String> = groups
            .into_iter()
            .map(|group| if group.is_empty() { "0".to_string() } else { group })
            .collect();
        return format!("{}::/48", normalized.join(":"));
    }
    raw
}

fn add_key(keys: &mut BTreeSet<RiskKey>, category: RiskCategory, value: impl Into<String>) {
    let value = value.into();
    if !value.trim().is_empty() {
        keys.insert(RiskKey::new(category, value));
    }
}

fn entity_own_keys(entity: &Entity, world: &RiskWorld) -> BTreeSet<RiskKey> {
    let mut keys = BTreeSet::new();
    add_key(&mut keys, RiskCategory::Direct, format!("entity:{}", entity.id));
    match &entity.attributes {
        EntityAttributes::Identity(_) => {}
        EntityAttributes::Address(address) => {
            add_key(
                &mut keys,
                RiskCategory::Address,
                format!("address_id:{}", entity.id),
            );
            if let Some(fingerprint) = &address.fingerprint {
                add_key(
                    &mut keys,
                    RiskCategory::Address,
                    format!("addr_fp:{}", normalize_fingerprint(fingerprint)),
                );
            }
        }
        EntityAttributes::Card(card) => {
            add_key(
                &mut keys,
                RiskCategory::Card,
                format!("card_id:{}", entity.id),
            );
            add_key(
                &mut keys,
                RiskCategory::Address,
                format!("address_id:{}", card.billing_address_id),
            );
            if let Some(address) = world.by_id.get(&card.billing_address_id) {
                if let EntityAttributes::Address(attrs) = &address.attributes {
                    if let Some(fingerprint) = &attrs.fingerprint {
                        add_key(
                            &mut keys,
                            RiskCategory::Address,
                            format!("addr_fp:{}", normalize_fingerprint(fingerprint)),
                        );
                    }
                }
            }
        }
        EntityAttributes::Phone(phone) => {
            add_key(
                &mut keys,
                RiskCategory::Phone,
                format!("phone_id:{}", entity.id),
            );
            add_key(
                &mut keys,
                RiskCategory::Phone,
                format!("phone_number:{}", normalize_phone(&phone.number_digits)),
            );
        }
        EntityAttributes::Email(email) => {
            keys.extend(email_keys(&entity.id, email));
        }
        EntityAttributes::ProxyNode(_) => {
            add_key(
                &mut keys,
                RiskCategory::Cidr,
                format!("proxy_node:{}", entity.id),
            );
        }
        EntityAttributes::BrowserContainer(container) => {
            add_key(
                &mut keys,
                RiskCategory::Container,
                format!("container_id:{}", entity.id),
            );
            if let Some(hash) = &container.fingerprint_hash {
                add_key(
                    &mut keys,
                    RiskCategory::Container,
                    format!("container_fp:{}", normalize_fingerprint(hash)),
                );
            }
        }
        EntityAttributes::PlatformAccount(platform) => {
            if let Some(email_id) = &platform.primary_email_id {
                add_key(
                    &mut keys,
                    RiskCategory::Email,
                    format!("email_id:{email_id}"),
                );
            }
            if let Some(snapshot) = &platform.registration_address_snapshot {
                add_key(
                    &mut keys,
                    RiskCategory::Address,
                    format!("addr_fp:{}", normalize_fingerprint(&snapshot.fingerprint)),
                );
            }
            if let Some(snapshot_id) = &platform.registration_ip_snapshot_id {
                add_key(
                    &mut keys,
                    RiskCategory::Cidr,
                    format!("ip_snapshot:{snapshot_id}"),
                );
                if let Some(snapshot) = world.ip_by_id.get(snapshot_id) {
                    add_key(
                        &mut keys,
                        RiskCategory::Cidr,
                        format!("cidr:{}", normalize_cidr(&snapshot.cidr)),
                    );
                }
            }
            if let Some(container_id) = &platform.container_id {
                add_key(
                    &mut keys,
                    RiskCategory::Container,
                    format!("container_id:{container_id}"),
                );
            }
        }
        EntityAttributes::CloudAccount(cloud) => {
            // 云账号引用的 SSH 公钥构成跨组复用面：把有效且未归档的 SshKey
            // 实体特征键传播到 CloudAccount，闭合 CloudAccount <-> SshKey 污染路径。
            for server in &cloud.servers {
                let Some(ssh_key_id) = server.ssh_key_id.as_deref() else {
                    continue;
                };
                let Some(ssh_entity) = world.by_id.get(ssh_key_id) else {
                    continue;
                };
                let EntityAttributes::SshKey(ssh) = &ssh_entity.attributes else {
                    continue;
                };
                add_key(
                    &mut keys,
                    RiskCategory::Ssh,
                    format!("ssh_id:{}", ssh_entity.id),
                );
                add_key(
                    &mut keys,
                    RiskCategory::Ssh,
                    format!("ssh_fp:{}", normalize_ssh_fingerprint(&ssh.fingerprint)),
                );
            }
        }
        EntityAttributes::SshKey(ssh) => {
            add_key(
                &mut keys,
                RiskCategory::Ssh,
                format!("ssh_id:{}", entity.id),
            );
            add_key(
                &mut keys,
                RiskCategory::Ssh,
                format!("ssh_fp:{}", normalize_ssh_fingerprint(&ssh.fingerprint)),
            );
        }
    }
    keys
}

fn email_keys(entity_id: &str, email: &EmailAttributes) -> BTreeSet<RiskKey> {
    let mut keys = BTreeSet::new();
    add_key(
        &mut keys,
        RiskCategory::Email,
        format!("email_id:{entity_id}"),
    );
    add_key(
        &mut keys,
        RiskCategory::Email,
        format!("email_address:{}", normalize_email(&email.address)),
    );
    if let Some(recovery) = &email.recovery_email {
        let normalized = normalize_email(recovery);
        add_key(
            &mut keys,
            RiskCategory::Email,
            format!("email_address:{normalized}"),
        );
        add_key(
            &mut keys,
            RiskCategory::Email,
            format!("recovery_email:{normalized}"),
        );
    }
    if let Some(recovery) = &email.recovery_phone {
        let normalized = normalize_phone(recovery);
        add_key(
            &mut keys,
            RiskCategory::Phone,
            format!("phone_number:{normalized}"),
        );
        add_key(
            &mut keys,
            RiskCategory::Phone,
            format!("recovery_phone:{normalized}"),
        );
    }
    keys
}

fn build_feature_keys(world: &mut RiskWorld) {
    let mut own_keys: HashMap<String, BTreeSet<RiskKey>> = HashMap::new();
    for entity in &world.entities {
        own_keys.insert(entity.id.clone(), entity_own_keys(entity, world));
    }

    for snapshot in world.ip_by_id.values() {
        let cidr_key = RiskKey::new(
            RiskCategory::Cidr,
            format!("cidr:{}", normalize_cidr(&snapshot.cidr)),
        );
        if let Some(proxy_id) = &snapshot.proxy_node_id {
            own_keys
                .entry(proxy_id.clone())
                .or_default()
                .insert(cidr_key.clone());
        }
        for platform_id in &snapshot.bound_platform_ids {
            own_keys
                .entry(platform_id.clone())
                .or_default()
                .insert(cidr_key.clone());
        }
    }

    let mut neighbors: HashMap<String, BTreeSet<String>> = HashMap::new();
    for edge in &world.edges {
        neighbors
            .entry(edge.from_entity_id.clone())
            .or_default()
            .insert(edge.to_entity_id.clone());
        neighbors
            .entry(edge.to_entity_id.clone())
            .or_default()
            .insert(edge.from_entity_id.clone());
    }

    let mut closure: HashMap<String, BTreeSet<RiskKey>> = HashMap::new();
    for entity in &world.entities {
        let mut keys = own_keys.get(&entity.id).cloned().unwrap_or_default();
        if let Some(linked) = neighbors.get(&entity.id) {
            for neighbor_id in linked {
                if let Some(neighbor_keys) = own_keys.get(neighbor_id) {
                    keys.extend(neighbor_keys.iter().cloned());
                }
            }
        }
        // `entity:` 键只用于内部直接边判定，不参与跨实体共享。
        keys.retain(|key| key.category != RiskCategory::Direct);
        closure.insert(entity.id.clone(), keys);
    }

    world.closure_keys = closure;
    world.neighbors = neighbors;
}

#[derive(Debug, Default)]
struct ConflictPair {
    explicit: bool,
    categories: BTreeSet<&'static str>,
    source_ids: BTreeSet<String>,
    affected_ids: BTreeSet<String>,
}

fn conflict_pair<'a>(
    pairs: &'a mut BTreeMap<(String, String), ConflictPair>,
    left: &str,
    right: &str,
) -> &'a mut ConflictPair {
    let key = if left <= right {
        (left.to_string(), right.to_string())
    } else {
        (right.to_string(), left.to_string())
    };
    pairs.entry(key).or_default()
}

/// 共享特征键对应的独立源实体（SSH 密钥 / 容器 / 地址 / 卡 / 邮箱 / 手机 / 代理）。
fn conflict_source_ids_for_key(
    world: &RiskWorld,
    key: &RiskKey,
    owners: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut sources = BTreeSet::new();
    for prefix in [
        "ssh_id:",
        "container_id:",
        "address_id:",
        "card_id:",
        "phone_id:",
        "email_id:",
        "proxy_node:",
    ] {
        if let Some(entity_id) = key.value.strip_prefix(prefix) {
            if world.by_id.contains_key(entity_id) {
                sources.insert(entity_id.to_string());
            }
        }
    }
    if sources.is_empty() {
        for owner in owners {
            if world.by_id.contains_key(owner) {
                sources.insert(owner.clone());
            }
        }
    }
    sources
}

fn conflict_category_rank(category: &str) -> u8 {
    match category {
        "address" => 0,
        "card" => 1,
        "email" => 2,
        "phone" => 3,
        "cidr" => 4,
        "ssh" => 5,
        "container" => 6,
        _ => 7,
    }
}

/// 总览冲突源：显式跨组边 + 隐性关联跨组复用（含 CloudAccount 引用的 SSH 密钥）。
///
/// 完全复用 `RiskWorld` 的特征闭包与 `groups_disjoint` / `either_group_isolation`
/// 规则，不引入第二套风控判定。同一无序实体对只产出一项，冲突分类取最高风险特征。
pub fn collect_overview_conflicts(
    conn: &Connection,
) -> Result<Vec<OverviewConflictItem>, IpcError> {
    let world = RiskWorld::load_from_conn(conn)?;

    let mut own_keys: HashMap<String, BTreeSet<RiskKey>> = HashMap::new();
    for entity in &world.entities {
        own_keys.insert(entity.id.clone(), entity_own_keys(entity, &world));
    }
    let mut key_owners: BTreeMap<RiskKey, BTreeSet<String>> = BTreeMap::new();
    for (entity_id, keys) in &own_keys {
        for key in keys {
            if key.category == RiskCategory::Direct {
                continue;
            }
            key_owners
                .entry(key.clone())
                .or_default()
                .insert(entity_id.clone());
        }
    }

    let mut pairs: BTreeMap<(String, String), ConflictPair> = BTreeMap::new();

    // 1) 显式跨组边。
    for edge in &world.edges {
        let from_groups = world.groups_of(&edge.from_entity_id);
        let to_groups = world.groups_of(&edge.to_entity_id);
        if !world.groups_disjoint(from_groups, to_groups)
            || !world.either_group_isolation(from_groups, to_groups)
        {
            continue;
        }
        let pair = conflict_pair(&mut pairs, &edge.from_entity_id, &edge.to_entity_id);
        pair.explicit = true;
        pair.categories.insert("direct");
        pair.source_ids.insert(edge.from_entity_id.clone());
        pair.source_ids.insert(edge.to_entity_id.clone());
        pair.affected_ids.insert(edge.from_entity_id.clone());
        pair.affected_ids.insert(edge.to_entity_id.clone());
    }

    // 2) 隐性关联跨组复用：同一特征键被分属隔离组的实体共享。
    for (key, owners) in &key_owners {
        if owners.len() < 2 {
            continue;
        }
        let sources = conflict_source_ids_for_key(&world, key, owners);
        let owner_list: Vec<&String> = owners.iter().collect();
        for left_index in 0..owner_list.len() {
            for right_index in (left_index + 1)..owner_list.len() {
                let left = owner_list[left_index];
                let right = owner_list[right_index];
                let left_groups = world.groups_of(left);
                let right_groups = world.groups_of(right);
                if !world.groups_disjoint(left_groups, right_groups)
                    || !world.either_group_isolation(left_groups, right_groups)
                {
                    continue;
                }
                let pair = conflict_pair(&mut pairs, left, right);
                pair.categories.insert(key.category.code());
                if sources.is_empty() {
                    pair.source_ids.insert(left.clone());
                    pair.source_ids.insert(right.clone());
                } else {
                    pair.source_ids.extend(sources.iter().cloned());
                }
                pair.affected_ids.insert(left.clone());
                pair.affected_ids.insert(right.clone());
            }
        }
    }

    let mut items = Vec::with_capacity(pairs.len());
    for ((left, right), pair) in pairs {
        let category = if pair.explicit {
            "direct"
        } else {
            pair.categories
                .iter()
                .copied()
                .min_by_key(|category| conflict_category_rank(category))
                .unwrap_or("direct")
        };
        let label = match category {
            "direct" => "跨组直接关联边".to_string(),
            other => format!(
                "{}跨组复用",
                match other {
                    "address" => RiskCategory::Address.label(),
                    "card" => RiskCategory::Card.label(),
                    "email" => RiskCategory::Email.label(),
                    "phone" => RiskCategory::Phone.label(),
                    "cidr" => RiskCategory::Cidr.label(),
                    "ssh" => RiskCategory::Ssh.label(),
                    "container" => RiskCategory::Container.label(),
                    _ => "关联特征",
                }
            ),
        };
        items.push(OverviewConflictItem {
            id: format!("conf_{category}_{left}_{right}"),
            category: category.to_string(),
            label,
            severity: "err".to_string(),
            source_entity_ids: pair.source_ids.into_iter().collect(),
            affected_entity_ids: pair.affected_ids.into_iter().collect(),
        });
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(items)
}

// ---------------------------------------------------------------------------
// 确定性风险传导（唯一实现）
// ---------------------------------------------------------------------------

fn source_factor(status: &RiskStatus) -> Option<f64> {
    match status {
        RiskStatus::Banned => Some(1.0),
        RiskStatus::RiskHold => Some(0.8),
        _ => None,
    }
}

fn source_status(status: &RiskStatus) -> Option<RiskSourceStatus> {
    match status {
        RiskStatus::Banned => Some(RiskSourceStatus::Banned),
        RiskStatus::RiskHold => Some(RiskSourceStatus::RiskHold),
        _ => None,
    }
}

fn propagate(world: &RiskWorld) -> Propagation {
    let mut result = Propagation::default();
    let mut sources: Vec<&Entity> = world
        .entities
        .iter()
        .filter(|entity| source_status(&entity.status).is_some())
        .collect();
    sources.sort_by(|left, right| left.id.cmp(&right.id));

    for source in sources {
        let Some(status) = source_status(&source.status) else {
            continue;
        };
        let factor = source_factor(&source.status).unwrap_or(0.0);
        let exposure = world.keys_of(&source.id);
        let direct = world.neighbors.get(&source.id);
        for target in &world.entities {
            if target.id == source.id {
                continue;
            }
            let direct_edge = direct.is_some_and(|ids| ids.contains(&target.id));
            let shared: Vec<&RiskKey> = world
                .keys_of(&target.id)
                .iter()
                .filter(|key| exposure.contains(*key))
                .collect();
            if !direct_edge && shared.is_empty() {
                continue;
            }
            let strongest = shared
                .iter()
                .map(|key| key.category)
                .max_by(|left, right| left.weight().total_cmp(&right.weight()))
                .unwrap_or(RiskCategory::Direct);
            let category = if direct_edge {
                RiskCategory::Direct
            } else {
                strongest
            };
            let weight = (category.weight() * factor * 1000.0).round() / 1000.0;
            let reason = if direct_edge {
                format!("{}直接关联风险源", category.label())
            } else {
                format!("{}关联风险源", category.label())
            };
            result
                .taints
                .entry(target.id.clone())
                .or_default()
                .push(Taint {
                    source_id: source.id.clone(),
                    source_status: status.clone(),
                    weight,
                    reason,
                });
            result.affected.insert(target.id.clone());
        }
    }

    for taints in result.taints.values_mut() {
        taints.sort_by(|left, right| left.source_id.cmp(&right.source_id));
    }
    result
}

fn max_taint_weight(taints: &[Taint]) -> f64 {
    taints
        .iter()
        .fold(0.0_f64, |acc, taint| acc.max(taint.weight))
}

fn score_tier(score: u8) -> RiskSeverityTier {
    if score >= TIER_ERR_SCORE {
        RiskSeverityTier::Err
    } else if score >= TIER_WARN_SCORE {
        RiskSeverityTier::Warn
    } else {
        RiskSeverityTier::Ok
    }
}

// ---------------------------------------------------------------------------
// 详情 / 图谱投影公共判定
// ---------------------------------------------------------------------------

fn entity_is_sensitive(entity: &Entity) -> bool {
    matches!(
        entity.entity_type,
        EntityType::Identity
            | EntityType::Card
            | EntityType::Email
            | EntityType::Phone
            | EntityType::SshKey
            | EntityType::CloudAccount
    ) || value_has_secret_pointer(
        &serde_json::to_value(&entity.attributes).unwrap_or(Value::Null),
    )
}

fn value_has_secret_pointer(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            key.ends_with("_ref")
                || key.ends_with("_refs")
                || matches!(
                    key.as_str(),
                    "documents" | "security_questions" | "mail_channel"
                )
                || value_has_secret_pointer(child)
        }),
        Value::Array(items) => items.iter().any(value_has_secret_pointer),
        _ => false,
    }
}

fn high_risk_density(world: &RiskWorld, entity_id: &str) -> u32 {
    let own_keys = world.keys_of(entity_id);
    let mut accounts: HashSet<&str> = HashSet::new();
    for other in &world.entities {
        if other.id == entity_id {
            continue;
        }
        if !matches!(
            other.entity_type,
            EntityType::PlatformAccount | EntityType::CloudAccount
        ) {
            continue;
        }
        if world.keys_of(&other.id).iter().any(|key| {
            matches!(key.category, RiskCategory::Address | RiskCategory::Card)
                && own_keys.contains(key)
        }) {
            accounts.insert(other.id.as_str());
        }
    }
    let snapshot_hits = world
        .ip_by_id
        .values()
        .filter(|snapshot| snapshot.risk_score >= 50)
        .filter(|snapshot| {
            snapshot.bound_platform_ids.iter().any(|id| id == entity_id)
                || snapshot.proxy_node_id.as_deref() == Some(entity_id)
                || world.by_id.get(entity_id).is_some_and(|entity| {
                    matches!(
                        &entity.attributes,
                        EntityAttributes::PlatformAccount(platform)
                            if platform.registration_ip_snapshot_id.as_deref()
                                == Some(snapshot.id.as_str())
                    )
                })
        })
        .count() as u32;
    accounts.len() as u32 + snapshot_hits
}

fn platform_duplicate(world: &RiskWorld, entity_id: &str, target_platform: &str) -> bool {
    let target = target_platform.trim().to_lowercase();
    let matches_platform = |id: &str| {
        world.by_id.get(id).is_some_and(|entity| {
            matches!(
                &entity.attributes,
                EntityAttributes::PlatformAccount(platform)
                    if platform.platform_name.trim().to_lowercase() == target
            )
        })
    };
    if matches_platform(entity_id) {
        return true;
    }
    world
        .neighbors
        .get(entity_id)
        .is_some_and(|neighbors| neighbors.iter().any(|id| matches_platform(id)))
}

fn extra_request_keys(request: &PreflightScoreRequest) -> BTreeSet<RiskKey> {
    let mut keys = BTreeSet::new();
    if let Some(fingerprint) = &request.address_fingerprint {
        add_key(
            &mut keys,
            RiskCategory::Address,
            format!("addr_fp:{}", normalize_fingerprint(fingerprint)),
        );
    }
    if let Some(cidr) = &request.cidr {
        add_key(
            &mut keys,
            RiskCategory::Cidr,
            format!("cidr:{}", normalize_cidr(cidr)),
        );
    }
    keys
}

// ---------------------------------------------------------------------------
// 对外 API
// ---------------------------------------------------------------------------

pub fn compute_risk_propagation(
    db: &SqlCipherDb,
    entity_id: &str,
) -> Result<RiskPropagationReport, IpcError> {
    compute_risk_propagation_scoped(db, entity_id, None)
}

/// 按单一档案边界重算风险传导：实体/边/分组关系/IP 快照仅取自
/// `locked_profile_id` 对应档案，避免跨档案来源、隐式关联或分组冲突污染报告。
pub fn compute_risk_propagation_scoped(
    db: &SqlCipherDb,
    entity_id: &str,
    locked_profile_id: Option<&str>,
) -> Result<RiskPropagationReport, IpcError> {
    let trimmed = entity_id.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("entity_id 不得为空"));
    }
    let world = load_world_scoped(db, locked_profile_id)?;
    let target = world
        .by_id
        .get(trimmed)
        .ok_or_else(|| IpcError::not_found(format!("实体不存在: {trimmed}")))?;
    let propagation = propagate(&world);
    let now = now_millis();

    let mut sources: Vec<RiskPropagation> = Vec::new();
    if let Some(taints) = propagation.taints.get(&target.id) {
        for taint in taints {
            sources.push(RiskPropagation {
                source_entity_id: taint.source_id.clone(),
                source_status: taint.source_status.clone(),
                weight: taint.weight,
                propagated_at: now,
                reason: Some(taint.reason.clone()),
            });
        }
    }
    if let Some(status) = source_status(&target.status) {
        sources.push(RiskPropagation {
            source_entity_id: target.id.clone(),
            source_status: status,
            weight: 1.0,
            propagated_at: now,
            reason: Some("实体本身即为封禁/高危风险源".to_string()),
        });
    }
    sources.sort_by(|left, right| {
        left.source_entity_id
            .cmp(&right.source_entity_id)
            .then_with(|| right.weight.total_cmp(&left.weight))
    });
    sources.dedup_by(|left, right| left.source_entity_id == right.source_entity_id);

    let max_weight = sources
        .iter()
        .fold(0.0_f64, |acc, entry| acc.max(entry.weight));
    let cross_group_conflict = world.cross_group_conflict(&target.id);
    let implicit_ids = world.implicit_link_ids(&target.id, None);
    let mut reasons = Vec::new();
    for source in &sources {
        if let Some(reason) = &source.reason {
            reasons.push(format!("{}: {}", source.source_entity_id, reason));
        }
    }
    if cross_group_conflict {
        reasons.push("跨隔离分组共享资产或存在跨组边".to_string());
    }
    if !implicit_ids.is_empty() {
        reasons.push(format!(
            "存在 {} 条未纳入同一安全组的隐性关联",
            implicit_ids.len()
        ));
    }
    reasons.sort();
    reasons.dedup();

    let target_is_risk_relevant = source_status(&target.status).is_some()
        || propagation.taints.contains_key(&target.id);
    let affected_entity_ids: Vec<String> = if target_is_risk_relevant {
        propagation.affected.iter().cloned().collect()
    } else {
        Vec::new()
    };
    let tier = if target_is_risk_relevant || cross_group_conflict {
        RiskSeverityTier::Err
    } else if !implicit_ids.is_empty() {
        RiskSeverityTier::Warn
    } else {
        RiskSeverityTier::Ok
    };

    Ok(RiskPropagationReport {
        target_entity_id: target.id.clone(),
        max_weight,
        tier,
        cross_group_conflict,
        implicit_link_count: implicit_ids.len() as u64,
        sources,
        affected_entity_ids,
        reasons,
    })
}

pub fn preflight_score(
    db: &SqlCipherDb,
    index: &AdjacencyIndex,
    request: &PreflightScoreRequest,
) -> Result<PreflightScoreResponse, IpcError> {
    let world = load_world(db)?;
    preflight_score_with_world(&world, request, |entity_id| {
        index.edge_ids(entity_id).len() as u32
    })
}

/// 事务内共享预检入口：复用同一套 `risk.rs` 规则，避免事务内外 TOCTOU。
pub fn preflight_score_in_conn(
    conn: &Connection,
    request: &PreflightScoreRequest,
) -> Result<PreflightScoreResponse, IpcError> {
    let world = load_world_in_conn(conn)?;
    preflight_score_with_world(&world, request, |entity_id| {
        world
            .edges
            .iter()
            .filter(|edge| edge.from_entity_id == entity_id || edge.to_entity_id == entity_id)
            .count() as u32
    })
}

fn preflight_score_with_world(
    world: &RiskWorld,
    request: &PreflightScoreRequest,
    degree_of: impl Fn(&str) -> u32,
) -> Result<PreflightScoreResponse, IpcError> {
    let target_platform = request.target_platform_name.trim();
    if target_platform.is_empty() {
        return Err(IpcError::invalid_argument("target_platform_name 不得为空"));
    }
    let propagation = propagate(world);
    let request_keys = extra_request_keys(request);

    let mut seen = HashSet::new();
    let mut candidate_ids: Vec<String> = Vec::new();
    for id in &request.candidate_entity_ids {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("candidate_entity_ids 不得包含空 ID"));
        }
        if !world.by_id.contains_key(trimmed) {
            return Err(IpcError::invalid_argument(format!(
                "候选实体不存在: {trimmed}"
            )));
        }
        if seen.insert(trimmed.to_string()) {
            candidate_ids.push(trimmed.to_string());
        }
    }

    let mut candidates = Vec::new();
    let mut cross_blocked = Vec::new();
    for entity_id in &candidate_ids {
        let entity = world
            .by_id
            .get(entity_id)
            .ok_or_else(|| IpcError::invalid_argument(format!("候选实体不存在: {entity_id}")))?;
        let duplicate = platform_duplicate(world, entity_id, target_platform);
        let tainted = source_status(&entity.status).is_some()
            || propagation.taints.contains_key(entity_id);
        let cross_conflict = match &request.group_id {
            Some(group_id) => {
                let own_groups = world.groups_of(entity_id);
                own_groups.iter().any(|id| id != group_id)
                    && (world.group_is_isolation(group_id)
                        || own_groups.iter().any(|id| world.group_is_isolation(id)))
            }
            None => world.cross_group_conflict(entity_id),
        };
        let implicit_ids = world.implicit_link_ids(entity_id, request.group_id.as_deref());
        let mut implicit = !implicit_ids.is_empty();
        if !request_keys.is_empty()
            && world
                .keys_of(entity_id)
                .iter()
                .any(|key| request_keys.contains(key))
        {
            implicit = true;
        }
        let density = high_risk_density(world, entity_id);
        let degree = degree_of(entity_id);

        let flag = |value: bool| if value { 1 } else { 0 };
        let score = (100 * flag(duplicate)
            + 80 * flag(tainted)
            + 45 * flag(cross_conflict)
            + 20 * flag(implicit)
            + 12 * density
            + 3 * degree)
            .min(255) as u8;

        let mut reasons = Vec::new();
        if duplicate {
            reasons.push(format!("已注册/绑定目标平台 {target_platform}"));
        }
        if tainted {
            reasons.push("自身封禁或受风险源传导污染".to_string());
        }
        if cross_conflict {
            reasons.push("与目标分组存在隔离分组冲突".to_string());
            cross_blocked.push(format!(
                "候选实体 {entity_id} 与目标分组存在跨隔离组硬冲突"
            ));
        }
        if implicit {
            reasons.push(format!("存在 {} 条跨组隐性关联", implicit_ids.len()));
        }
        if density > 0 {
            reasons.push(format!("高风控地址/卡/IP 密度 {density}"));
        }
        if degree > 0 {
            reasons.push(format!("关联度数 {degree}"));
        }

        candidates.push(PreflightCandidateScore {
            entity_id: entity_id.clone(),
            entity_type: entity.entity_type.clone(),
            tier: if cross_conflict {
                RiskSeverityTier::Err
            } else {
                score_tier(score)
            },
            score,
            linked_count: degree as u64,
            cross_group_conflict: cross_conflict,
            reasons,
        });
    }

    candidates.sort_by(|left, right| {
        left.score
            .cmp(&right.score)
            .then_with(|| left.entity_id.cmp(&right.entity_id))
    });

    let mut blocked_reasons = BTreeSet::new();
    for reason in cross_blocked {
        blocked_reasons.insert(reason);
    }
    let mut warnings = BTreeSet::new();
    if !request_keys.is_empty() {
        for other in &world.entities {
            let collision = world
                .keys_of(&other.id)
                .iter()
                .filter(|key| request_keys.contains(key))
                .map(|key| key.category)
                .max_by(|left, right| left.weight().total_cmp(&right.weight()));
            let Some(category) = collision else {
                continue;
            };
            let is_high_risk = source_status(&other.status).is_some()
                || propagation.taints.contains_key(&other.id)
                || high_risk_density(&world, &other.id) >= 2;
            let is_duplicate =
                platform_duplicate(&world, &other.id, target_platform);
            let message = format!(
                "{} 与既有实体 {} 碰撞（{}）",
                category.label(),
                other.id,
                other.display_name
            );
            if is_high_risk || is_duplicate {
                blocked_reasons.insert(message);
            } else {
                warnings.insert(message);
            }
        }
    }

    let max_candidate = candidates.iter().map(|item| item.score).max().unwrap_or(0);
    let overall_score = if !blocked_reasons.is_empty() {
        max_candidate.max(TIER_ERR_SCORE)
    } else if !warnings.is_empty() {
        max_candidate.max(TIER_WARN_SCORE)
    } else {
        max_candidate
    };

    Ok(PreflightScoreResponse {
        overall_tier: score_tier(overall_score),
        overall_score,
        candidates,
        blocked_reasons: blocked_reasons.into_iter().collect(),
        warnings: warnings.into_iter().collect(),
    })
}

pub fn project_graph(
    db: &SqlCipherDb,
    index: &AdjacencyIndex,
) -> Result<GraphProjectionResponse, IpcError> {
    let world = load_world(db)?;
    let propagation = propagate(&world);

    let mut nodes = Vec::with_capacity(world.entities.len());
    let mut tainted_node_count = 0_u64;
    for entity in &world.entities {
        let is_source = source_status(&entity.status).is_some();
        let taints = propagation.taints.get(&entity.id);
        let tainted = is_source || taints.is_some();
        let conflict = world.cross_group_conflict(&entity.id);
        let implicit_ids = world.implicit_link_ids(&entity.id, None);
        let risk_state = if tainted {
            GraphNodeRiskState::Taint
        } else if conflict {
            GraphNodeRiskState::Conflict
        } else if !implicit_ids.is_empty() {
            GraphNodeRiskState::Shadow
        } else {
            GraphNodeRiskState::Ok
        };
        let risk_weight = if is_source {
            source_factor(&entity.status).unwrap_or(1.0)
        } else if let Some(taints) = taints {
            max_taint_weight(taints)
        } else if conflict {
            CONFLICT_WEIGHT
        } else if !implicit_ids.is_empty() {
            SHADOW_WEIGHT
        } else {
            0.0
        };
        let detail = if is_source {
            match entity.status {
                RiskStatus::Banned => "风险源：已封禁".to_string(),
                RiskStatus::RiskHold => "风险源：高危拒付".to_string(),
                _ => "风险源".to_string(),
            }
        } else if let Some(taints) = taints {
            format!("受 {} 个风险源传导", taints.len())
        } else if conflict {
            "跨组隔离冲突".to_string()
        } else if !implicit_ids.is_empty() {
            format!("隐性关联 {} 条", implicit_ids.len())
        } else {
            "隔离合规".to_string()
        };
        if tainted {
            tainted_node_count += 1;
        }
        nodes.push(GraphProjectionNode {
            id: entity.id.clone(),
            label: entity.display_name.clone(),
            entity_type: entity.entity_type.clone(),
            status: entity.status.clone(),
            risk_state,
            risk_weight: (risk_weight * 1000.0).round() / 1000.0,
            group_ids: world.groups_of(&entity.id).to_vec(),
            region_code: entity.region_code.clone(),
            degree: index.edge_ids(&entity.id).len() as u32,
            sensitive: entity_is_sensitive(entity),
            detail,
        });
    }

    let mut edges = Vec::with_capacity(world.edges.len());
    let mut shadow_edge_count = 0_u64;
    let mut conflict_edge_count = 0_u64;
    for edge in &world.edges {
        let endpoints_tainted = propagation
            .taints
            .contains_key(&edge.from_entity_id)
            || propagation.taints.contains_key(&edge.to_entity_id)
            || source_status(&world.by_id[&edge.from_entity_id].status).is_some()
            || source_status(&world.by_id[&edge.to_entity_id].status).is_some();
        let from_groups = world.groups_of(&edge.from_entity_id);
        let to_groups = world.groups_of(&edge.to_entity_id);
        let cross_group_conflict = world.groups_disjoint(from_groups, to_groups)
            && world.either_group_isolation(from_groups, to_groups);
        let implicit_link = world.shares_implicit(&edge.from_entity_id, &edge.to_entity_id)
            || matches!(
                edge.relation,
                EdgeRelation::SameAddress
                    | EdgeRelation::SameIpCidr
                    | EdgeRelation::SameContainer
                    | EdgeRelation::SshFingerprintMatch
            );
        let risk_state = if endpoints_tainted {
            GraphNodeRiskState::Taint
        } else if cross_group_conflict {
            GraphNodeRiskState::Conflict
        } else if implicit_link {
            GraphNodeRiskState::Shadow
        } else {
            GraphNodeRiskState::Ok
        };
        match risk_state {
            GraphNodeRiskState::Shadow => shadow_edge_count += 1,
            GraphNodeRiskState::Conflict => conflict_edge_count += 1,
            GraphNodeRiskState::Taint | GraphNodeRiskState::Ok => {}
        }
        edges.push(GraphProjectionEdge {
            id: edge.id.clone(),
            source: edge.from_entity_id.clone(),
            target: edge.to_entity_id.clone(),
            relation: edge.relation.clone(),
            risk_state,
            group_id: edge.group_id.clone(),
            cross_group_conflict,
            implicit_link,
        });
    }

    let mut groups = Vec::with_capacity(world.groups.len());
    for group in &world.groups {
        let member_count = world
            .entities
            .iter()
            .filter(|entity| entity.group_ids.iter().any(|id| id == &group.id))
            .count() as u64;
        groups.push(GraphProjectionGroup {
            id: group.id.clone(),
            name: group.name.clone(),
            cross_group_isolation: group.cross_group_isolation,
            member_count,
        });
    }

    Ok(GraphProjectionResponse {
        nodes,
        edges,
        groups,
        tainted_node_count,
        shadow_edge_count,
        conflict_edge_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        AddressAttributes, CardAttributes, CardBrand, CloudAccountAttributes,
        PlatformAccountAttributes, PlatformAccountStatus, ServerEntry, ServiceType, SshAlgorithm,
        SshKeyAttributes,
    };
    use crate::ipc::PreflightScoreRequest;
    use crate::runtime::AdjacencyIndex;

    struct Harness {
        dir: std::path::PathBuf,
        db: SqlCipherDb,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-risk-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[5u8; 32]).unwrap();
            db.initialize().unwrap();
            Self { dir, db }
        }

        fn insert_group(&self, id: &str, isolation: bool) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at) \
                     VALUES (?1, ?2, ?3, 0, 1);",
                    rusqlite::params![id, id, if isolation { 1_i64 } else { 0_i64 }],
                )
                .unwrap();
        }

        fn insert_entity(&self, entity: &Entity) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, region_code, status, \
                     attributes_json, risk_json, tags_json, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '[]', '[]', ?7, ?7);",
                    rusqlite::params![
                        entity.id,
                        serde_json::to_value(&entity.entity_type)
                            .unwrap()
                            .as_str()
                            .unwrap(),
                        entity.display_name,
                        entity.region_code,
                        serde_json::to_value(&entity.status)
                            .unwrap()
                            .as_str()
                            .unwrap(),
                        serde_json::to_string(&entity.attributes).unwrap(),
                        entity.created_at,
                    ],
                )
                .unwrap();
            for group_id in &entity.group_ids {
                self.db
                    .conn()
                    .execute(
                        "INSERT OR IGNORE INTO entity_groups (entity_id, group_id) VALUES (?1, ?2);",
                        rusqlite::params![entity.id, group_id],
                    )
                    .unwrap();
            }
        }

        fn insert_edge(&self, id: &str, from: &str, to: &str) {
            self.insert_edge_with_relation(id, from, to, "uses");
        }

        fn insert_edge_with_relation(&self, id: &str, from: &str, to: &str, relation: &str) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 1);",
                    rusqlite::params![id, from, to, relation],
                )
                .unwrap();
        }

        fn insert_ip(&self, id: &str, cidr: &str, risk_score: u8) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO ip_snapshots (id, exact_ip, cidr, network_type, risk_score, \
                     country_code, captured_at, source, created_at) \
                     VALUES (?1, ?2, ?3, 'residential_isp', ?4, 'US', 1, 'manual', 1);",
                    rusqlite::params![id, "1.2.3.4", cidr, risk_score],
                )
                .unwrap();
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn address_attrs(fingerprint: &str) -> AddressAttributes {
        AddressAttributes {
            label: None,
            country_code: "US".to_string(),
            region_code: None,
            admin_area: None,
            city: None,
            line1: None,
            line2: None,
            postal_code: "94107".to_string(),
            fingerprint: Some(fingerprint.to_string()),
            fingerprint_algo: None,
            is_default_billing: None,
            notes: None,
        }
    }

    fn platform_attrs(name: &str) -> PlatformAccountAttributes {
        PlatformAccountAttributes {
            platform_name: name.to_string(),
            service_type: ServiceType::Subscriptions,
            login_url: None,
            login_method: None,
            primary_email_id: None,
            handle: None,
            password_ref: None,
            password_hint: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: Vec::new(),
            registration_identity_id: None,
            registration_address_snapshot: None,
            registration_postal_code: None,
            registration_ip_snapshot_id: None,
            registered_at: None,
            container_id: None,
            status: Some(PlatformAccountStatus::Active),
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }
    }

    fn entity(
        id: &str,
        display_name: &str,
        status: RiskStatus,
        attributes: EntityAttributes,
        group_ids: &[&str],
    ) -> Entity {
        let now = 1_760_000_000_000_i64;
        Entity {
            id: id.to_string(),
            entity_type: attributes.entity_type(),
            display_name: display_name.to_string(),
            region_code: None,
            group_ids: group_ids.iter().map(|id| id.to_string()).collect(),
            status,
            risk_propagation: Vec::new(),
            tags: Vec::new(),
            attributes,
            created_at: now,
            updated_at: now,
            archived_at: None,
        }
    }

    fn tainted_targets(db: &SqlCipherDb) -> Vec<String> {
        let index = AdjacencyIndex::build(db).unwrap();
        let projection = project_graph(db, &index).unwrap();
        projection
            .nodes
            .iter()
            .filter(|node| node.risk_state == GraphNodeRiskState::Taint)
            .map(|node| node.id.clone())
            .collect()
    }

    #[test]
    fn propagation_covers_seven_asset_classes_and_projects_graph() {
        let harness = Harness::new("seven");
        harness.insert_group("grp_iso", true);
        harness.insert_group("grp_open", false);

        let mut source_platform = platform_attrs("SourceHub");
        source_platform.registration_address_snapshot = Some(crate::core::entities::AddressSnapshot {
            address_id: None,
            country_code: "US".to_string(),
            region_code: None,
            admin_area: None,
            city: None,
            line1: None,
            line2: None,
            postal_code: "94107".to_string(),
            fingerprint: "fp-shared-address".to_string(),
            fingerprint_algo: None,
            captured_at: 1,
        });
        source_platform.primary_email_id = Some("ent_email".to_string());
        source_platform.registration_ip_snapshot_id = Some("ip_shared".to_string());
        source_platform.container_id = Some("ent_container".to_string());

        let source = entity(
            "ent_source",
            "Banned Source",
            RiskStatus::Banned,
            EntityAttributes::PlatformAccount(source_platform),
            &["grp_iso"],
        );
        harness.insert_entity(&source);
        harness.insert_ip("ip_shared", "203.0.113.9/24", 90);

        harness.insert_entity(&entity(
            "ent_email",
            "shared@example.com",
            RiskStatus::Normal,
            EntityAttributes::Email(EmailAttributes {
                address: "shared@example.com".to_string(),
                provider: None,
                login_method: None,
                recovery_email: Some("recover@example.com".to_string()),
                recovery_phone: Some("+1 555 0100".to_string()),
                totp_secret_ref: None,
                backup_codes_ref: None,
                session_state_ref: None,
                owner_identity_id: None,
                mail_channel: None,
                notes: None,
            }),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_phone",
            "+1 555 0100",
            RiskStatus::Normal,
            EntityAttributes::Phone(crate::core::entities::PhoneAttributes {
                country_code: "US".to_string(),
                number_digits: "15550100".to_string(),
                number_formatted: None,
                carrier: None,
                line_type: None,
                monthly_fee: None,
                owner_identity_id: None,
                notes: None,
            }),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_address",
            "Shared Address",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-shared-address")),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_card",
            "Shared Card",
            RiskStatus::Normal,
            EntityAttributes::Card(CardAttributes {
                label: None,
                holder_identity_id: None,
                brand: CardBrand::Visa,
                last4: "4242".to_string(),
                pan_ref: None,
                expiry_month: None,
                expiry_year: None,
                cvv_ref: None,
                billing_address_id: "ent_address".to_string(),
                bin_country: None,
                currency: None,
                status: None,
                notes: None,
            }),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_ssh",
            "Shared SSH",
            RiskStatus::Normal,
            EntityAttributes::SshKey(SshKeyAttributes {
                algorithm: SshAlgorithm::Ed25519,
                public_key: "ssh-ed25519 AAAA".to_string(),
                fingerprint: "SHA256:shared".to_string(),
                private_key_ref: None,
                comment: None,
                created_at: None,
            }),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_container",
            "Shared Container",
            RiskStatus::Normal,
            EntityAttributes::BrowserContainer(crate::core::entities::BrowserContainerAttributes {
                label: "container".to_string(),
                container_kind: None,
                profile_hint: None,
                fingerprint_hash: Some("container-fp".to_string()),
                group_id: None,
                status: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: None,
            }),
            &[],
        ));

        for (index, asset) in [
            "ent_address",
            "ent_card",
            "ent_email",
            "ent_phone",
            "ent_ssh",
            "ent_container",
        ]
        .iter()
        .enumerate()
        {
            harness.insert_edge(&format!("edge_src_{index}"), "ent_source", asset);
        }

        let targets = [
            ("ent_t_addr", EntityAttributes::Address(address_attrs("fp-shared-address"))),
            (
                "ent_t_card",
                EntityAttributes::Card(CardAttributes {
                    label: None,
                    holder_identity_id: None,
                    brand: CardBrand::Visa,
                    last4: "4242".to_string(),
                    pan_ref: None,
                    expiry_month: None,
                    expiry_year: None,
                    cvv_ref: None,
                    billing_address_id: "ent_address".to_string(),
                    bin_country: None,
                    currency: None,
                    status: None,
                    notes: None,
                }),
            ),
            (
                "ent_t_email",
                EntityAttributes::Email(EmailAttributes {
                    address: "other@example.com".to_string(),
                    provider: None,
                    login_method: None,
                    recovery_email: Some("recover@example.com".to_string()),
                    recovery_phone: None,
                    totp_secret_ref: None,
                    backup_codes_ref: None,
                    session_state_ref: None,
                    owner_identity_id: None,
                    mail_channel: None,
                    notes: None,
                }),
            ),
            (
                "ent_t_phone",
                EntityAttributes::Phone(crate::core::entities::PhoneAttributes {
                    country_code: "US".to_string(),
                    number_digits: "15550100".to_string(),
                    number_formatted: None,
                    carrier: None,
                    line_type: None,
                    monthly_fee: None,
                    owner_identity_id: None,
                    notes: None,
                }),
            ),
            (
                "ent_t_ssh",
                EntityAttributes::SshKey(SshKeyAttributes {
                    algorithm: SshAlgorithm::Ed25519,
                    public_key: "ssh-ed25519 AAAA".to_string(),
                    fingerprint: "SHA256:shared".to_string(),
                    private_key_ref: None,
                    comment: None,
                    created_at: None,
                }),
            ),
            (
                "ent_t_container",
                EntityAttributes::BrowserContainer(crate::core::entities::BrowserContainerAttributes {
                    label: "container".to_string(),
                    container_kind: None,
                    profile_hint: None,
                    fingerprint_hash: Some("container-fp".to_string()),
                    group_id: None,
                    status: None,
                    session_state_ref: None,
                    cookie_ttl_summary: None,
                    notes: None,
                }),
            ),
        ];
        for (id, attrs) in targets {
            harness.insert_entity(&entity(id, id, RiskStatus::Normal, attrs, &["grp_open"]));
        }
        harness.insert_entity(&entity(
            "ent_t_cidr",
            "ent_t_cidr",
            RiskStatus::Normal,
            {
                let mut platform = platform_attrs("CidrTarget");
                platform.registration_ip_snapshot_id = Some("ip_shared".to_string());
                EntityAttributes::PlatformAccount(platform)
            },
            &["grp_open"],
        ));
        harness.insert_entity(&entity(
            "ent_t_card_edge",
            "ent_t_card_edge",
            RiskStatus::Normal,
            EntityAttributes::PlatformAccount(platform_attrs("CardTarget")),
            &["grp_open"],
        ));
        harness.insert_edge("edge_t_card", "ent_t_card_edge", "ent_card");

        let report = compute_risk_propagation(&harness.db, "ent_t_addr").unwrap();
        assert_eq!(report.tier, RiskSeverityTier::Err);
        assert!(report.max_weight >= 0.8);
        assert!(report
            .sources
            .iter()
            .any(|source| source.source_entity_id == "ent_source"));
        assert!(report.cross_group_conflict);
        assert!(report.implicit_link_count >= 1);

        let tainted = tainted_targets(&harness.db);
        for id in [
            "ent_t_addr",
            "ent_t_card",
            "ent_t_card_edge",
            "ent_t_email",
            "ent_t_phone",
            "ent_t_cidr",
            "ent_t_ssh",
            "ent_t_container",
        ] {
            assert!(tainted.iter().any(|value| value == id), "{id} 必须被传导");
        }

        let index = AdjacencyIndex::build(&harness.db).unwrap();
        let projection = project_graph(&harness.db, &index).unwrap();
        assert!(projection.tainted_node_count >= 9);
        assert!(projection
            .edges
            .iter()
            .filter(|edge| edge.source == "ent_source")
            .all(|edge| edge.risk_state == GraphNodeRiskState::Taint));
        let card = projection
            .nodes
            .iter()
            .find(|node| node.id == "ent_card")
            .unwrap();
        assert!(card.sensitive, "银行卡节点必须标记为敏感类");
        assert!(!card.detail.is_empty());
        let group = projection
            .groups
            .iter()
            .find(|group| group.id == "grp_iso")
            .unwrap();
        assert_eq!(group.member_count, 1);
    }

    #[test]
    fn graph_projection_marks_conflict_and_shadow_edges() {
        let harness = Harness::new("graph_edges");
        harness.insert_group("grp_iso", true);
        harness.insert_group("grp_open", false);
        harness.insert_group("grp_other", false);
        harness.insert_entity(&entity(
            "ent_conf_a",
            "Conflict A",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-conflict")),
            &["grp_iso"],
        ));
        harness.insert_entity(&entity(
            "ent_conf_b",
            "Conflict B",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-conflict")),
            &["grp_open"],
        ));
        harness.insert_edge_with_relation(
            "edge_conflict",
            "ent_conf_a",
            "ent_conf_b",
            "same_address",
        );
        harness.insert_entity(&entity(
            "ent_shadow_a",
            "Shadow A",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-shadow")),
            &["grp_open"],
        ));
        harness.insert_entity(&entity(
            "ent_shadow_b",
            "Shadow B",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-shadow")),
            &["grp_other"],
        ));
        harness.insert_edge_with_relation(
            "edge_shadow",
            "ent_shadow_a",
            "ent_shadow_b",
            "same_address",
        );

        let index = AdjacencyIndex::build(&harness.db).unwrap();
        let projection = project_graph(&harness.db, &index).unwrap();
        let conflict = projection
            .edges
            .iter()
            .find(|edge| edge.id == "edge_conflict")
            .unwrap();
        assert_eq!(conflict.risk_state, GraphNodeRiskState::Conflict);
        assert!(conflict.cross_group_conflict);
        let shadow = projection
            .edges
            .iter()
            .find(|edge| edge.id == "edge_shadow")
            .unwrap();
        assert_eq!(shadow.risk_state, GraphNodeRiskState::Shadow);
        assert!(shadow.implicit_link);
        assert!(projection.conflict_edge_count >= 1);
        assert!(projection.shadow_edge_count >= 1);

        let node = projection
            .nodes
            .iter()
            .find(|node| node.id == "ent_conf_a")
            .unwrap();
        assert_eq!(node.risk_state, GraphNodeRiskState::Conflict);
        let node = projection
            .nodes
            .iter()
            .find(|node| node.id == "ent_shadow_a")
            .unwrap();
        assert_eq!(node.risk_state, GraphNodeRiskState::Shadow);
        assert_eq!(projection.tainted_node_count, 0);
    }

    #[test]
    fn preflight_orders_three_tiers_and_reports_collisions() {
        let harness = Harness::new("preflight");
        harness.insert_group("grp_iso", true);
        harness.insert_group("grp_other", false);

        harness.insert_entity(&entity(
            "ent_source",
            "Banned Source",
            RiskStatus::Banned,
            {
                let mut platform = platform_attrs("Acme");
                platform.registration_address_snapshot = Some(crate::core::entities::AddressSnapshot {
                    address_id: None,
                    country_code: "US".to_string(),
                    region_code: None,
                    admin_area: None,
                    city: None,
                    line1: None,
                    line2: None,
                    postal_code: "94107".to_string(),
                    fingerprint: "fp-risk".to_string(),
                    fingerprint_algo: None,
                    captured_at: 1,
                });
                EntityAttributes::PlatformAccount(platform)
            },
            &["grp_iso"],
        ));
        harness.insert_entity(&entity(
            "ent_duplicate",
            "Duplicate Acme",
            RiskStatus::Normal,
            EntityAttributes::PlatformAccount(platform_attrs("acme")),
            &["grp_other"],
        ));
        harness.insert_entity(&entity(
            "ent_cross",
            "Cross Group",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-cross")),
            &["grp_other"],
        ));
        harness.insert_entity(&entity(
            "ent_isolation_asset",
            "Isolation Asset",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-cross")),
            &["grp_iso"],
        ));
        harness.insert_entity(&entity(
            "ent_cross_shadow",
            "Cross Shadow",
            RiskStatus::Normal,
            EntityAttributes::Address(address_attrs("fp-cross")),
            &["grp_other"],
        ));
        harness.insert_entity(&entity(
            "ent_clean",
            "Clean",
            RiskStatus::Normal,
            EntityAttributes::Email(EmailAttributes {
                address: "clean@example.com".to_string(),
                provider: None,
                login_method: None,
                recovery_email: None,
                recovery_phone: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                session_state_ref: None,
                owner_identity_id: None,
                mail_channel: None,
                notes: None,
            }),
            &["grp_iso"],
        ));

        let index = AdjacencyIndex::build(&harness.db).unwrap();
        let response = preflight_score(
            &harness.db,
            &index,
            &PreflightScoreRequest {
                target_platform_name: "Acme".to_string(),
                group_id: Some("grp_iso".to_string()),
                candidate_entity_ids: vec![
                    "ent_duplicate".to_string(),
                    "ent_cross".to_string(),
                    "ent_clean".to_string(),
                ],
                cidr: None,
                address_fingerprint: None,
            },
        )
        .unwrap();

        assert_eq!(response.candidates[0].entity_id, "ent_clean");
        assert_eq!(response.candidates[0].tier, RiskSeverityTier::Ok);
        let cross = response
            .candidates
            .iter()
            .find(|item| item.entity_id == "ent_cross")
            .unwrap();
        assert_eq!(cross.tier, RiskSeverityTier::Err);
        assert!(cross.cross_group_conflict);
        assert!(cross.score >= 65, "跨组 45 + 隐性 20 必须计入");
        assert!(cross.reasons.iter().any(|reason| reason.contains("隐性关联")));
        let duplicate = response
            .candidates
            .iter()
            .find(|item| item.entity_id == "ent_duplicate")
            .unwrap();
        assert_eq!(duplicate.tier, RiskSeverityTier::Err);
        assert!(duplicate.score >= 100);
        assert!(response
            .candidates
            .windows(2)
            .all(|pair| pair[0].score <= pair[1].score));

        let collision = preflight_score(
            &harness.db,
            &index,
            &PreflightScoreRequest {
                target_platform_name: "Acme".to_string(),
                group_id: Some("grp_other".to_string()),
                candidate_entity_ids: vec!["ent_clean".to_string()],
                cidr: None,
                address_fingerprint: Some("fp-risk".to_string()),
            },
        )
        .unwrap();
        assert_eq!(collision.overall_tier, RiskSeverityTier::Err);
        assert!(!collision.blocked_reasons.is_empty());
    }

    #[test]
    fn missing_entity_is_not_found() {
        let harness = Harness::new("missing");
        let err = compute_risk_propagation(&harness.db, "ent_missing").unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::NotFound);
    }

    fn ssh_attrs(fingerprint: &str) -> EntityAttributes {
        EntityAttributes::SshKey(SshKeyAttributes {
            algorithm: SshAlgorithm::Ed25519,
            public_key: "ssh-ed25519 AAAA".to_string(),
            fingerprint: fingerprint.to_string(),
            private_key_ref: None,
            comment: None,
            created_at: None,
        })
    }

    fn cloud_attrs(ssh_key_id: &str) -> EntityAttributes {
        EntityAttributes::CloudAccount(CloudAccountAttributes {
            console_url: "https://console.example.com".to_string(),
            account_id: None,
            tenancy_id: None,
            root_credential_ref: None,
            iam_credential_refs: Vec::new(),
            mfa_recovery_refs: Vec::new(),
            api_export_format: None,
            api_export_ref: None,
            servers: vec![ServerEntry {
                host: "10.0.0.1".to_string(),
                ssh_user: "root".to_string(),
                port: Some(22),
                os: None,
                region_code: None,
                ssh_key_id: Some(ssh_key_id.to_string()),
            }],
            notes: None,
        })
    }

    #[test]
    fn cloud_account_ssh_reuse_keeps_base64_fingerprint_case_sensitive() {
        let harness = Harness::new("cloud_ssh");
        harness.insert_group("grp_a", true);
        harness.insert_group("grp_b", true);
        harness.insert_entity(&entity(
            "ent_ssh_a",
            "SSH A",
            RiskStatus::Normal,
            ssh_attrs("SHA256:AbCdEf0123456789"),
            &["grp_a"],
        ));
        harness.insert_entity(&entity(
            "ent_ssh_b",
            "SSH B",
            RiskStatus::Normal,
            ssh_attrs("SHA256:aBcDeF0123456789"),
            &["grp_b"],
        ));
        harness.insert_entity(&entity(
            "ent_cloud_a",
            "Cloud A",
            RiskStatus::Normal,
            cloud_attrs("ent_ssh_a"),
            &["grp_a"],
        ));
        harness.insert_entity(&entity(
            "ent_cloud_b",
            "Cloud B",
            RiskStatus::Normal,
            cloud_attrs("ent_ssh_b"),
            &["grp_b"],
        ));

        let world = load_world(&harness.db).unwrap();
        assert!(world
            .keys_of("ent_cloud_a")
            .contains(&RiskKey::new(
                RiskCategory::Ssh,
                "ssh_id:ent_ssh_a".to_string()
            )));
        assert!(world
            .keys_of("ent_cloud_a")
            .contains(&RiskKey::new(
                RiskCategory::Ssh,
                "ssh_fp:SHA256:AbCdEf0123456789".to_string()
            )));
        // 仅 Base64 大小写不同 -> 不得视为同一 SSH 指纹。
        assert!(!world.shares_implicit("ent_cloud_a", "ent_cloud_b"));

        // 将 B 的指纹改成与 A 完全一致后，跨组复用必须立即闭合。
        let updated = serde_json::to_string(&ssh_attrs("SHA256:AbCdEf0123456789")).unwrap();
        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET attributes_json = ?1 WHERE id = 'ent_ssh_b';",
                rusqlite::params![updated],
            )
            .unwrap();
        let world = load_world(&harness.db).unwrap();
        assert!(world.shares_implicit("ent_cloud_a", "ent_cloud_b"));
        assert!(world.cross_group_conflict("ent_cloud_a"));
    }

    #[test]
    fn overview_conflicts_detect_cloud_account_ssh_reuse_with_source_entity() {
        let harness = Harness::new("overview_ssh");
        harness.insert_group("grp_a", true);
        harness.insert_group("grp_b", true);
        harness.insert_entity(&entity(
            "ent_ssh_shared",
            "Shared SSH",
            RiskStatus::Normal,
            ssh_attrs("SHA256:SharedFingerprint0123456789"),
            &[],
        ));
        harness.insert_entity(&entity(
            "ent_cloud_a",
            "Cloud A",
            RiskStatus::Normal,
            cloud_attrs("ent_ssh_shared"),
            &["grp_a"],
        ));
        harness.insert_entity(&entity(
            "ent_cloud_b",
            "Cloud B",
            RiskStatus::Normal,
            cloud_attrs("ent_ssh_shared"),
            &["grp_b"],
        ));

        let items = collect_overview_conflicts(harness.db.conn()).unwrap();
        let ssh = items
            .iter()
            .find(|item| item.category == "ssh")
            .expect("必须检出 CloudAccount 跨组 SSH 复用");
        assert_eq!(ssh.severity, "err");
        assert!(
            ssh.source_entity_ids
                .iter()
                .any(|id| id == "ent_ssh_shared"),
            "冲突源必须包含共享 SshKey 实体: {ssh:?}"
        );
        assert!(ssh
            .affected_entity_ids
            .iter()
            .any(|id| id == "ent_cloud_a"));
        assert!(ssh
            .affected_entity_ids
            .iter()
            .any(|id| id == "ent_cloud_b"));
    }
}
