//! 内存热图谱引擎：`HashMap` 主存储 + 节点→边邻接索引 + 类型索引，保障 O(1) 读取与高效轴心投影。
//!
//! V0.1 冻结夹具：生产启动路径不引用本模块，仅保留确定性图谱回归测试。

#![allow(dead_code)] // 冻结测试夹具：保留确定性图谱回归，生产启动路径不引用。

use std::collections::{HashMap, HashSet};

use crate::core::models::{
    AccountStatus, DeleteEntityKind, DeleteEntityResult, EdgeDetail, MatrixProjection, MatrixRow,
    NodeDetail, NodeType, SearchHit, SearchHitKind, VaultDocument, VaultEdge, VaultMeta, VaultNode,
};

pub struct GraphStore {
    meta: VaultMeta,
    nodes: HashMap<String, VaultNode>,
    edges: HashMap<String, VaultEdge>,
    /// node_id -> 引用该节点的 edge_id 集合（source_hub / platform / linked_asset 三种角色）。
    node_edges: HashMap<String, Vec<String>>,
    type_index: HashMap<NodeType, Vec<String>>,
}

impl GraphStore {
    pub fn from_doc(doc: VaultDocument) -> Self {
        let mut store = Self {
            meta: doc.meta,
            nodes: HashMap::new(),
            edges: HashMap::new(),
            node_edges: HashMap::new(),
            type_index: HashMap::new(),
        };
        for node in doc.nodes {
            store.insert_node_raw(node);
        }
        for edge in doc.edges {
            store.insert_edge_raw(edge);
        }
        store
    }

    pub fn to_doc(&self) -> VaultDocument {
        let mut nodes: Vec<VaultNode> = self.nodes.values().cloned().collect();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut edges: Vec<VaultEdge> = self.edges.values().cloned().collect();
        edges.sort_by(|a, b| a.id.cmp(&b.id));
        VaultDocument {
            meta: self.meta.clone(),
            nodes,
            edges,
        }
    }

    #[cfg(test)]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[cfg(test)]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    #[cfg(test)]
    pub fn node(&self, node_id: &str) -> Option<&VaultNode> {
        self.nodes.get(node_id)
    }

    #[cfg(test)]
    pub fn edge(&self, edge_id: &str) -> Option<&VaultEdge> {
        self.edges.get(edge_id)
    }

    /// 轴心投影：纵轴取 `pivot_type` 节点（非 OUT 在前、OUT 沉底），横轴取全部平台节点。
    pub fn get_matrix(&self, pivot_type: NodeType, include_out: bool) -> MatrixProjection {
        let mut hubs: Vec<&VaultNode> = self
            .type_nodes(pivot_type)
            .filter(|node| include_out || node.status != AccountStatus::Out)
            .collect();
        hubs.sort_by(|a, b| {
            (a.status == AccountStatus::Out)
                .cmp(&(b.status == AccountStatus::Out))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut columns: Vec<VaultNode> = self.type_nodes(NodeType::Platform).cloned().collect();
        columns.sort_by(|a, b| a.id.cmp(&b.id));

        let rows = hubs
            .into_iter()
            .map(|hub| self.build_matrix_row(hub, &columns))
            .collect();

        MatrixProjection {
            pivot_type,
            columns,
            rows,
        }
    }

    fn build_matrix_row(&self, hub: &VaultNode, columns: &[VaultNode]) -> MatrixRow {
        let mut cells: HashMap<String, Option<VaultEdge>> = HashMap::with_capacity(columns.len());
        for platform in columns {
            cells.insert(platform.id.clone(), None);
        }
        let mut linked_users: Vec<VaultNode> = Vec::new();
        let mut linked_cards: Vec<VaultNode> = Vec::new();

        for edge_id in self.edge_ids_for(&hub.id) {
            let Some(edge) = self.edges.get(edge_id) else {
                continue;
            };
            let touches_hub = edge.source_hub_id == hub.id
                || edge.linked_asset_ids.iter().any(|id| id == &hub.id);
            if !touches_hub {
                continue;
            }

            if let Some(slot) = cells.get_mut(&edge.platform_id) {
                let should_replace = match slot {
                    Some(existing) => {
                        existing.status == AccountStatus::Out && edge.status != AccountStatus::Out
                    }
                    None => true,
                };
                if should_replace {
                    *slot = Some(edge.clone());
                }
            }

            for asset_id in &edge.linked_asset_ids {
                if asset_id == &hub.id {
                    continue;
                }
                let Some(asset) = self.nodes.get(asset_id) else {
                    continue;
                };
                match asset.node_type {
                    NodeType::Person => push_unique_node(&mut linked_users, asset),
                    NodeType::Card => push_unique_node(&mut linked_cards, asset),
                    _ => {}
                }
            }
        }

        linked_users.sort_by(|a, b| a.id.cmp(&b.id));
        linked_cards.sort_by(|a, b| a.id.cmp(&b.id));

        MatrixRow {
            hub: hub.clone(),
            cells,
            linked_users,
            linked_cards,
            is_out: hub.status == AccountStatus::Out,
        }
    }

    /// 单节点 1 跳上下文：关联边（source_hub / platform / linked_asset 任一角色）与去重后的相邻节点。
    pub fn get_node_detail(&self, node_id: &str) -> Result<NodeDetail, String> {
        let node = self
            .nodes
            .get(node_id)
            .cloned()
            .ok_or_else(|| format!("node not found: {node_id}"))?;

        let mut edge_ids: Vec<String> = self.edge_ids_for(node_id).to_vec();
        edge_ids.sort();
        edge_ids.dedup();

        let mut edges: Vec<VaultEdge> = Vec::with_capacity(edge_ids.len());
        let mut connected: HashSet<String> = HashSet::new();
        for edge_id in &edge_ids {
            let Some(edge) = self.edges.get(edge_id) else {
                continue;
            };
            for reference in std::iter::once(&edge.source_hub_id)
                .chain(std::iter::once(&edge.platform_id))
                .chain(edge.linked_asset_ids.iter())
            {
                if reference != node_id {
                    connected.insert(reference.clone());
                }
            }
            edges.push(edge.clone());
        }

        let mut connected_nodes: Vec<VaultNode> = connected
            .into_iter()
            .filter_map(|id| self.nodes.get(&id).cloned())
            .collect();
        connected_nodes.sort_by(|a, b| a.id.cmp(&b.id));

        Ok(NodeDetail {
            node,
            edges,
            connected_nodes,
        })
    }

    pub fn get_edge_detail(&self, edge_id: &str) -> Result<EdgeDetail, String> {
        let edge = self
            .edges
            .get(edge_id)
            .cloned()
            .ok_or_else(|| format!("edge not found: {edge_id}"))?;
        let source_hub = self
            .nodes
            .get(&edge.source_hub_id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "edge {edge_id} references missing source hub {}",
                    edge.source_hub_id
                )
            })?;
        let platform = self.nodes.get(&edge.platform_id).cloned().ok_or_else(|| {
            format!(
                "edge {edge_id} references missing platform {}",
                edge.platform_id
            )
        })?;

        let mut seen: HashSet<String> = HashSet::new();
        let linked_assets: Vec<VaultNode> = edge
            .linked_asset_ids
            .iter()
            .filter(|id| seen.insert((*id).clone()))
            .filter_map(|id| self.nodes.get(id).cloned())
            .collect();

        Ok(EdgeDetail {
            edge,
            source_hub,
            platform,
            linked_assets,
        })
    }

    pub fn upsert_node(&mut self, node: VaultNode) -> Result<VaultNode, String> {
        validate_node(&node)?;
        self.insert_node_raw(node.clone());
        Ok(node)
    }

    pub fn upsert_edge(&mut self, edge: VaultEdge) -> Result<VaultEdge, String> {
        validate_edge(&edge)?;
        let platform = self
            .nodes
            .get(&edge.platform_id)
            .ok_or_else(|| format!("platform node not found: {}", edge.platform_id))?;
        if platform.node_type != NodeType::Platform {
            return Err(format!(
                "node {} is {:?}, expected platform",
                edge.platform_id, platform.node_type
            ));
        }
        if !self.nodes.contains_key(&edge.source_hub_id) {
            return Err(format!("source hub node not found: {}", edge.source_hub_id));
        }
        self.insert_edge_raw(edge.clone());
        Ok(edge)
    }

    /// ID 是否已被边占用；用于确定性 ID 碰撞检查，不依赖边的 FK 是否完整。
    pub(crate) fn contains_edge(&self, edge_id: &str) -> bool {
        self.edges.contains_key(edge_id)
    }

    /// 按 `(source_hub_id, platform_id)` 查找唯一交叉边。
    ///
    /// 同 pair 多于 1 条时返回可判别错误，绝不猜测“代表边”。
    pub fn find_edge_by_pair(
        &self,
        source_hub_id: &str,
        platform_id: &str,
    ) -> Result<Option<VaultEdge>, String> {
        let mut matched = self
            .edges
            .values()
            .filter(|edge| edge.source_hub_id == source_hub_id && edge.platform_id == platform_id);
        let Some(first) = matched.next() else {
            return Ok(None);
        };
        let duplicate_count = 1 + matched.count();
        if duplicate_count > 1 {
            return Err(format!(
                "pair_edge_duplicate:{source_hub_id}:{platform_id}:{duplicate_count}"
            ));
        }
        Ok(Some(first.clone()))
    }

    /// 删除节点（级联清理 source_hub/platform 引用边与 linked_asset 引用）或单条边。
    pub fn delete_entity(
        &mut self,
        kind: DeleteEntityKind,
        id: &str,
    ) -> Result<DeleteEntityResult, String> {
        match kind {
            DeleteEntityKind::Edge => {
                let removed = self
                    .edges
                    .remove(id)
                    .ok_or_else(|| format!("edge not found: {id}"))?;
                self.unindex_edge(&removed);
                Ok(DeleteEntityResult {
                    deleted_edge_count: 1,
                })
            }
            DeleteEntityKind::Node => {
                let node = self
                    .nodes
                    .remove(id)
                    .ok_or_else(|| format!("node not found: {id}"))?;
                self.remove_type_entry(node.node_type, id);
                let candidates = self.node_edges.remove(id).unwrap_or_default();
                let mut deleted_edge_count = 0usize;
                for edge_id in candidates {
                    let Some(edge) = self.edges.get(&edge_id).cloned() else {
                        continue;
                    };
                    if edge.source_hub_id == id || edge.platform_id == id {
                        self.edges.remove(&edge_id);
                        self.unindex_edge(&edge);
                        deleted_edge_count += 1;
                    } else if edge.linked_asset_ids.iter().any(|asset| asset == id) {
                        let mut updated = edge.clone();
                        updated.linked_asset_ids.retain(|asset| asset != id);
                        self.unindex_edge(&edge);
                        self.index_edge(&updated);
                        self.edges.insert(edge_id, updated);
                    }
                }
                Ok(DeleteEntityResult { deleted_edge_count })
            }
        }
    }

    /// 大小写不敏感模糊搜索；4 位数字尾号（卡尾号等）获得最高权重。
    pub fn search(&self, query: &str, limit: Option<usize>) -> Vec<SearchHit> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        let limit = limit.unwrap_or(20);
        let is_digits = needle.chars().all(|ch| ch.is_ascii_digit());
        let tail_needle = if is_digits && needle.len() == 4 {
            Some(needle.as_str())
        } else {
            None
        };

        let mut scored: Vec<(u32, SearchHit)> = Vec::new();

        for node in self.nodes.values() {
            let mut score = 0u32;
            if contains_lower(&node.label, &needle) {
                score = score.max(100);
            }
            if contains_lower(&node.alias_l0, &needle) {
                score = score.max(80);
            }
            if node
                .attrs
                .values()
                .any(|value| contains_lower(value, &needle))
            {
                score = score.max(60);
            }
            if node
                .region_tag
                .as_deref()
                .is_some_and(|tag| contains_lower(tag, &needle))
            {
                score = score.max(40);
            }
            if node
                .isolation_group
                .as_deref()
                .is_some_and(|group| contains_lower(group, &needle))
            {
                score = score.max(40);
            }
            if score == 0 {
                continue;
            }
            if tail_needle.is_some_and(|needle| has_digit_tail(&node.label, needle)) {
                score = 1000;
            }
            scored.push((
                score,
                SearchHit {
                    kind: SearchHitKind::Node,
                    id: node.id.clone(),
                    title: node.label.clone(),
                    subtitle: node.alias_l0.clone(),
                    status: node.status,
                    copy_value: node.label.clone(),
                },
            ));
        }

        for edge in self.edges.values() {
            let username = edge.account_meta.username.as_deref();
            let notes = edge.account_meta.notes.as_deref();
            let common_ip = edge.account_meta.common_ip.as_deref();
            let mut score = 0u32;
            if username.is_some_and(|value| contains_lower(value, &needle)) {
                score = score.max(100);
            }
            if notes.is_some_and(|value| contains_lower(value, &needle)) {
                score = score.max(60);
            }
            if common_ip.is_some_and(|value| contains_lower(value, &needle)) {
                score = score.max(50);
            }
            if edge.runtime_secrets.iter().any(|secret| {
                secret
                    .secret_hint
                    .as_deref()
                    .is_some_and(|hint| contains_lower(hint, &needle))
            }) {
                score = score.max(30);
            }
            if score == 0 {
                continue;
            }
            let source_label = self
                .nodes
                .get(&edge.source_hub_id)
                .map(|node| node.label.as_str())
                .unwrap_or("");
            let platform_label = self
                .nodes
                .get(&edge.platform_id)
                .map(|node| node.label.as_str())
                .unwrap_or("");
            let title = edge
                .account_meta
                .username
                .clone()
                .unwrap_or_else(|| edge.id.clone());
            scored.push((
                score,
                SearchHit {
                    kind: SearchHitKind::Edge,
                    id: edge.id.clone(),
                    title: title.clone(),
                    subtitle: format!("{source_label} · {platform_label}"),
                    status: edge.status,
                    copy_value: title,
                },
            ));
        }

        scored.sort_by(|(score_a, hit_a), (score_b, hit_b)| {
            score_b.cmp(score_a).then_with(|| hit_a.id.cmp(&hit_b.id))
        });
        scored.into_iter().take(limit).map(|(_, hit)| hit).collect()
    }

    fn type_nodes(&self, node_type: NodeType) -> impl Iterator<Item = &VaultNode> {
        self.type_index
            .get(&node_type)
            .into_iter()
            .flatten()
            .filter_map(|id| self.nodes.get(id))
    }

    fn edge_ids_for(&self, node_id: &str) -> &[String] {
        self.node_edges
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn insert_node_raw(&mut self, node: VaultNode) {
        if let Some(previous_type) = self.nodes.get(&node.id).map(|previous| previous.node_type) {
            if previous_type != node.node_type {
                self.remove_type_entry(previous_type, &node.id);
            }
        }
        if !self
            .type_index
            .get(&node.node_type)
            .is_some_and(|ids| ids.contains(&node.id))
        {
            self.type_index
                .entry(node.node_type)
                .or_default()
                .push(node.id.clone());
        }
        self.nodes.insert(node.id.clone(), node);
    }

    fn insert_edge_raw(&mut self, edge: VaultEdge) {
        if let Some(previous) = self.edges.get(&edge.id).cloned() {
            self.unindex_edge(&previous);
        }
        self.index_edge(&edge);
        self.edges.insert(edge.id.clone(), edge);
    }

    fn index_edge(&mut self, edge: &VaultEdge) {
        let mut keys: HashSet<&str> = HashSet::new();
        keys.insert(&edge.source_hub_id);
        keys.insert(&edge.platform_id);
        for asset_id in &edge.linked_asset_ids {
            keys.insert(asset_id);
        }
        for key in keys {
            let bucket = self.node_edges.entry(key.to_string()).or_default();
            if !bucket.contains(&edge.id) {
                bucket.push(edge.id.clone());
            }
        }
    }

    fn unindex_edge(&mut self, edge: &VaultEdge) {
        let keys = std::iter::once(&edge.source_hub_id)
            .chain(std::iter::once(&edge.platform_id))
            .chain(edge.linked_asset_ids.iter());
        for key in keys {
            if let Some(bucket) = self.node_edges.get_mut(key) {
                bucket.retain(|edge_id| edge_id != &edge.id);
            }
        }
    }

    fn remove_type_entry(&mut self, node_type: NodeType, node_id: &str) {
        if let Some(bucket) = self.type_index.get_mut(&node_type) {
            bucket.retain(|id| id != node_id);
        }
    }
}

fn validate_node(node: &VaultNode) -> Result<(), String> {
    if !has_valid_id(&node.id, "node_") {
        return Err(format!("node.id must match ^node_[a-z0-9_]+$: {}", node.id));
    }
    if node.label.trim().is_empty() {
        return Err(format!("node {} label must not be empty", node.id));
    }
    if node.alias_l0.trim().is_empty() {
        return Err(format!("node {} alias_l0 must not be empty", node.id));
    }
    if node.attrs.values().any(|value| value.is_empty()) {
        return Err(format!(
            "node {} contains empty attr value (use absent key instead)",
            node.id
        ));
    }
    Ok(())
}

fn validate_edge(edge: &VaultEdge) -> Result<(), String> {
    if !has_valid_id(&edge.id, "edge_") {
        return Err(format!("edge.id must match ^edge_[a-z0-9_]+$: {}", edge.id));
    }
    if edge.source_hub_id.trim().is_empty() {
        return Err(format!("edge {} source_hub_id must not be empty", edge.id));
    }
    if edge.platform_id.trim().is_empty() {
        return Err(format!("edge {} platform_id must not be empty", edge.id));
    }
    if edge.linked_asset_ids.iter().any(|id| id.trim().is_empty()) {
        return Err(format!(
            "edge {} linked_asset_ids must not contain empty ids",
            edge.id
        ));
    }
    let mut linked_assets = HashSet::new();
    if edge
        .linked_asset_ids
        .iter()
        .any(|id| !linked_assets.insert(id.as_str()))
    {
        return Err(format!("edge {} linked_asset_ids must be unique", edge.id));
    }
    Ok(())
}

fn has_valid_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

fn contains_lower(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_lowercase().contains(needle_lower)
}

fn push_unique_node(list: &mut Vec<VaultNode>, node: &VaultNode) {
    if !list.iter().any(|existing| existing.id == node.id) {
        list.push(node.clone());
    }
}

/// 命中数字尾号（如卡面 `Visa *4829` 中的 `4829`）。
fn has_digit_tail(text: &str, needle: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_digit())
        .filter(|group| !group.is_empty())
        .any(|group| group == needle || (group.len() > needle.len() && group.ends_with(needle)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{AccountMeta, DeleteEntityKind, EnvLock};
    use crate::core::storage::{PlainSandboxStorage, VaultStorage};
    use std::time::{Duration, Instant};

    const FIXTURE: &str = include_str!("../../../schemas/fixtures/mock_vault_v01.json");

    fn fixture_doc() -> VaultDocument {
        serde_json::from_str(FIXTURE).expect("mock_vault_v01.json must deserialize")
    }

    fn fixture_store() -> GraphStore {
        GraphStore::from_doc(fixture_doc())
    }

    #[test]
    fn contract_models_enforce_required_fields_and_unknown_fields() {
        let store = fixture_store();
        let node = store.node("node_email_01").unwrap();

        let mut node_json = serde_json::to_value(node).unwrap();
        node_json.as_object_mut().unwrap().remove("attrs");
        assert!(serde_json::from_value::<VaultNode>(node_json.clone()).is_err());

        node_json
            .as_object_mut()
            .unwrap()
            .insert("attrs".to_string(), serde_json::json!({}));
        node_json
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_string(), serde_json::json!(true));
        assert!(serde_json::from_value::<VaultNode>(node_json).is_err());

        let env_lock = EnvLock {
            proxy_node_id: None,
            ua_hash: None,
            browser_profile: "default".to_string(),
        };
        let env_json = serde_json::to_value(&env_lock).unwrap();
        assert!(env_json
            .get("proxy_node_id")
            .is_some_and(serde_json::Value::is_null));
        assert_eq!(
            serde_json::from_value::<EnvLock>(env_json).unwrap(),
            env_lock
        );

        let mut doc_json = serde_json::to_value(fixture_doc()).unwrap();
        doc_json.as_object_mut().unwrap().remove("nodes");
        assert!(serde_json::from_value::<VaultDocument>(doc_json).is_err());
    }

    #[test]
    fn fixture_deserializes_and_supports_four_hop_chain() {
        let store = fixture_store();
        assert_eq!(store.node_count(), 27);
        assert_eq!(store.edge_count(), 18);
        assert_eq!(
            store.node("node_email_01").unwrap().node_type,
            NodeType::Email
        );
        assert_eq!(
            store.node("node_email_03").unwrap().label,
            "raylay@example.com"
        );

        // hop 1: email_01
        let hop1 = store.get_node_detail("node_email_01").unwrap();
        assert!(hop1.edges.iter().any(|edge| edge.id == "edge_01"));
        // hop 2: edge_01
        let hop2 = store.get_edge_detail("edge_01").unwrap();
        assert_eq!(hop2.source_hub.id, "node_email_01");
        assert_eq!(hop2.platform.id, "node_plat_aws");
        assert_eq!(hop2.platform.node_type, NodeType::Platform);
        assert!(hop2
            .linked_assets
            .iter()
            .any(|node| node.id == "node_card_01"));
        // hop 3: card_01
        let hop3 = store.get_node_detail("node_card_01").unwrap();
        assert!(hop3.edges.iter().any(|edge| edge.id == "edge_01"));
        assert!(hop3.edges.iter().any(|edge| edge.id == "edge_07"));
        // hop 4: email_03 与 email_01 共用卡 *4829
        let hop4 = store.get_node_detail("node_email_03").unwrap();
        assert!(hop4.edges.iter().any(|edge| edge.id == "edge_07"));

        let round_trip = GraphStore::from_doc(store.to_doc());
        assert_eq!(round_trip.node_count(), 27);
        assert_eq!(round_trip.edge_count(), 18);
    }

    #[test]
    fn covers_seven_commands_and_four_pivot_types() {
        let mut store = fixture_store();

        // 1. 四类轴心切换
        for pivot in [
            NodeType::Email,
            NodeType::Phone,
            NodeType::Card,
            NodeType::Person,
        ] {
            let projection = store.get_matrix(pivot, true);
            assert_eq!(projection.pivot_type, pivot);
            assert!(!projection.rows.is_empty(), "pivot {pivot:?} has no hubs");
            assert!(
                projection
                    .columns
                    .iter()
                    .all(|column| column.node_type == NodeType::Platform),
                "columns must be platform nodes"
            );
        }

        let email_matrix = store.get_matrix(NodeType::Email, true);
        let row = email_matrix
            .rows
            .iter()
            .find(|row| row.hub.id == "node_email_01")
            .unwrap();
        assert_eq!(row.cells.len(), email_matrix.columns.len());
        assert_eq!(row.cells["node_plat_aws"].as_ref().unwrap().id, "edge_01");
        assert_eq!(
            row.cells["node_plat_google"].as_ref().unwrap().id,
            "edge_02"
        );
        assert_eq!(row.cells["node_plat_muse"].as_ref().unwrap().id, "edge_04");
        assert!(row
            .linked_users
            .iter()
            .any(|node| node.id == "node_person_ray"));
        assert!(row
            .linked_cards
            .iter()
            .any(|node| node.id == "node_card_01"));
        assert!(row
            .linked_cards
            .iter()
            .any(|node| node.id == "node_card_02"));

        // phone 轴心：phone_01 通过 linked_asset_ids 关联 edge_01 / edge_07
        let phone_matrix = store.get_matrix(NodeType::Phone, true);
        let phone_row = phone_matrix
            .rows
            .iter()
            .find(|row| row.hub.id == "node_phone_01")
            .unwrap();
        assert_eq!(
            phone_row.cells["node_plat_aws"].as_ref().unwrap().id,
            "edge_01"
        );

        // person 轴心：Ray 关联多条边
        let person_matrix = store.get_matrix(NodeType::Person, true);
        let person_row = person_matrix
            .rows
            .iter()
            .find(|row| row.hub.id == "node_person_ray")
            .unwrap();
        assert!(person_row
            .linked_cards
            .iter()
            .any(|node| node.id == "node_card_01"));

        // 2. node detail
        let detail = store.get_node_detail("node_email_01").unwrap();
        assert_eq!(detail.edges.len(), 4);
        assert!(detail
            .connected_nodes
            .iter()
            .any(|node| node.id == "node_plat_aws"));

        // 3. edge detail
        let edge_detail = store.get_edge_detail("edge_09").unwrap();
        assert_eq!(edge_detail.edge.status, AccountStatus::Appealing);
        assert_eq!(edge_detail.edge.incidents.len(), 1);

        // 4. upsert node
        let mut created = store.node("node_email_08").unwrap().clone();
        created.id = "node_email_99".to_string();
        created.label = "wo002-check@example.com".to_string();
        created.alias_l0 = "Email_99".to_string();
        created.status = AccountStatus::Cooldown;
        let saved = store.upsert_node(created).unwrap();
        assert_eq!(saved.id, "node_email_99");
        assert!(store
            .get_matrix(NodeType::Email, true)
            .rows
            .iter()
            .any(|row| row.hub.id == "node_email_99"));

        // 5. upsert edge（校验平台节点类型）
        let edge = VaultEdge {
            id: "edge_99".to_string(),
            source_hub_id: "node_email_99".to_string(),
            platform_id: "node_plat_aws".to_string(),
            linked_asset_ids: vec!["node_card_01".to_string(), "node_person_ray".to_string()],
            status: AccountStatus::Active,
            account_meta: AccountMeta {
                username: Some("wo002-check".to_string()),
                notes: Some("WO-002 upsert 自检".to_string()),
                ..Default::default()
            },
            incidents: Vec::new(),
            runtime_secrets: Vec::new(),
            session_binding: None,
        };
        store.upsert_edge(edge.clone()).unwrap();
        let matrix = store.get_matrix(NodeType::Email, true);
        let created_row = matrix
            .rows
            .iter()
            .find(|row| row.hub.id == "node_email_99")
            .unwrap();
        assert_eq!(
            created_row.cells["node_plat_aws"].as_ref().unwrap().id,
            "edge_99"
        );

        assert!(store
            .upsert_edge(VaultEdge {
                id: "edge_bad_platform".to_string(),
                source_hub_id: "node_email_99".to_string(),
                platform_id: "node_card_01".to_string(),
                ..edge.clone()
            })
            .is_err());
        assert!(store
            .upsert_edge(VaultEdge {
                id: "edge_bad_source".to_string(),
                source_hub_id: "node_missing".to_string(),
                ..edge.clone()
            })
            .is_err());
        assert!(store
            .upsert_edge(VaultEdge {
                linked_asset_ids: vec!["node_card_01".to_string(), "node_card_01".to_string()],
                ..edge.clone()
            })
            .is_err());
        let mut invalid_node = store.node("node_email_99").unwrap().clone();
        invalid_node.id = "invalid-node".to_string();
        assert!(store.upsert_node(invalid_node).is_err());

        // 6. search（大小写不敏感 + 尾号加权）
        assert_eq!(store.search("   ", Some(20)).len(), 0);
        let by_email = store.search("RAYYY", Some(20));
        assert!(by_email.iter().any(|hit| hit.id == "node_email_01"));
        assert!(by_email
            .iter()
            .any(|hit| hit.id == "edge_01" && hit.kind == SearchHitKind::Edge));
        let by_tail = store.search("4829", Some(20));
        assert_eq!(by_tail[0].id, "node_card_01");
        assert!(by_tail[0].title.contains("4829"));
        let by_note = store.search("地区漂移", Some(20));
        assert!(by_note.iter().any(|hit| hit.id == "edge_09"));

        // 7. delete edge / node
        let edge_delete = store
            .delete_entity(DeleteEntityKind::Edge, "edge_99")
            .unwrap();
        assert_eq!(edge_delete.deleted_edge_count, 1);
        assert!(store.edge("edge_99").is_none());
        let node_delete = store
            .delete_entity(DeleteEntityKind::Node, "node_email_99")
            .unwrap();
        assert_eq!(node_delete.deleted_edge_count, 0);
        assert!(store.node("node_email_99").is_none());
        assert!(store
            .delete_entity(DeleteEntityKind::Node, "node_missing")
            .is_err());
        assert!(store
            .delete_entity(DeleteEntityKind::Edge, "edge_missing")
            .is_err());
    }

    #[test]
    fn out_rows_sink_and_include_out_filters() {
        let store = fixture_store();
        let with_out = store.get_matrix(NodeType::Email, true);
        assert_eq!(with_out.rows.len(), 10);
        let first_out = with_out
            .rows
            .iter()
            .position(|row| row.is_out)
            .expect("fixture contains OUT hubs");
        assert_eq!(first_out, 8, "OUT hubs must sink below active hubs");
        assert!(with_out.rows[first_out..].iter().all(|row| row.is_out));
        assert_eq!(with_out.rows.last().unwrap().hub.id, "node_email_10");

        let without_out = store.get_matrix(NodeType::Email, false);
        assert_eq!(without_out.rows.len(), 8);
        assert!(without_out.rows.iter().all(|row| !row.is_out));
        assert!(without_out
            .rows
            .iter()
            .all(|row| row.hub.status != AccountStatus::Out));
    }

    #[test]
    fn delete_node_cascades_edges_and_strips_linked_asset_refs() {
        let mut store = fixture_store();

        // 卡节点仅作为 linked_asset 出现：不删边，但剔除引用
        let card_result = store
            .delete_entity(DeleteEntityKind::Node, "node_card_01")
            .unwrap();
        assert_eq!(card_result.deleted_edge_count, 0);
        assert!(store.node("node_card_01").is_none());
        assert!(store.edge("edge_01").is_some());
        assert!(store
            .to_doc()
            .edges
            .iter()
            .all(|edge| !edge.linked_asset_ids.iter().any(|id| id == "node_card_01")));
        assert!(store
            .get_node_detail("node_email_01")
            .unwrap()
            .edges
            .iter()
            .all(|edge| !edge.linked_asset_ids.iter().any(|id| id == "node_card_01")));

        // 邮箱轴心节点：4 条 source_hub 边级联删除
        let email_result = store
            .delete_entity(DeleteEntityKind::Node, "node_email_01")
            .unwrap();
        assert_eq!(email_result.deleted_edge_count, 4);
        for edge_id in ["edge_01", "edge_02", "edge_03", "edge_04"] {
            assert!(store.edge(edge_id).is_none(), "{edge_id} should be gone");
        }
        assert_eq!(store.edge_count(), 18 - 4);
        assert!(store.node("node_email_01").is_none());
        assert!(store
            .search("rayyy@example.com", Some(20))
            .iter()
            .all(|hit| hit.id != "node_email_01"));

        // 删除平台节点：所有挂在该平台的边级联删除
        let platform_result = store
            .delete_entity(DeleteEntityKind::Node, "node_plat_google")
            .unwrap();
        assert!(platform_result.deleted_edge_count > 0);
        assert!(store
            .to_doc()
            .edges
            .iter()
            .all(|edge| edge.platform_id != "node_plat_google"));
    }

    #[test]
    fn plain_sandbox_storage_is_atomic_reloads_and_rejects_invalid_files() {
        let dir =
            std::env::temp_dir().join(format!("anchor-vault-wo002-storage-{}", std::process::id()));
        let path = dir.join("nested").join("dev_sandbox.json");
        let storage = PlainSandboxStorage::new(path.clone());

        let empty = storage.load().expect("missing file must yield empty doc");
        assert_eq!(empty.meta.version, "1.0");
        assert_eq!(empty.meta.vault_id, "vault-v01-sandbox");
        assert!(empty.nodes.is_empty());
        assert!(empty.edges.is_empty());
        assert!(empty.meta.cold_blobs_index.is_empty());

        let mut doc = fixture_doc();
        doc.meta.vault_id = "vault-test-wo002".to_string();
        storage.save(&doc).expect("first save must succeed");
        assert!(path.is_file());
        assert!(!path.with_extension("json.tmp").exists());
        let reloaded = storage.load().expect("reload must succeed");
        assert_eq!(reloaded.meta.vault_id, "vault-test-wo002");
        assert_eq!(reloaded.nodes.len(), 27);
        assert_eq!(reloaded.edges.len(), 18);

        doc.meta.vault_id = "vault-test-wo002-second".to_string();
        storage.save(&doc).expect("second save must succeed");
        let reloaded_again = storage.load().unwrap();
        assert_eq!(reloaded_again.meta.vault_id, "vault-test-wo002-second");
        assert_eq!(reloaded_again.nodes, doc.nodes);

        std::fs::write(&path, " \n").expect("write empty sandbox fixture");
        assert!(
            storage.load().is_err(),
            "existing empty file must be rejected"
        );
        doc.meta.version = "2.0".to_string();
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(
            storage.load().is_err(),
            "unsupported version must be rejected"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matrix_and_search_topology_at_500_nodes_1500_edges() {
        let store = synthetic_store(300, 5, 100, 95);
        assert_eq!(store.node_count(), 500);
        assert_eq!(store.edge_count(), 1500);

        let projection = store.get_matrix(NodeType::Email, true);
        assert_eq!(projection.rows.len(), 300);
        assert_eq!(projection.columns.len(), 5);
        assert_eq!(projection.rows.iter().filter(|row| row.is_out).count(), 12);

        let populated_cells: usize = projection
            .rows
            .iter()
            .map(|row| row.cells.values().filter(|cell| cell.is_some()).count())
            .sum();
        assert_eq!(populated_cells, 1500);

        let hits = store.search("4829", Some(20));
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "node_card_0");
        assert!(hits.len() <= 20);

        let username_hits = store.search("user0_plat0", Some(20));
        assert!(!username_hits.is_empty());
        assert_eq!(username_hits[0].id, "edge_0_0");
        assert_eq!(username_hits[0].title, "user0_plat0");
    }

    #[test]
    #[ignore = "wall-clock performance benchmark; run with cargo test --release -- --ignored"]
    fn bench_matrix_and_search_under_10ms_at_500_nodes_1500_edges() {
        let store = synthetic_store(300, 5, 100, 95);
        assert_eq!(store.node_count(), 500);
        assert_eq!(store.edge_count(), 1500);

        let _ = store.get_matrix(NodeType::Email, true);
        let started = Instant::now();
        let projection = store.get_matrix(NodeType::Email, true);
        let matrix_elapsed = started.elapsed();
        assert_eq!(projection.rows.len(), 300);
        assert_eq!(projection.columns.len(), 5);

        let _ = store.search("4829", Some(20));
        let started = Instant::now();
        let hits = store.search("4829", Some(20));
        let search_elapsed = started.elapsed();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "node_card_0");
        assert!(hits.len() <= 20);

        assert!(
            matrix_elapsed < Duration::from_millis(10),
            "get_matrix took {matrix_elapsed:?}"
        );
        assert!(
            search_elapsed < Duration::from_millis(10),
            "search took {search_elapsed:?}"
        );
    }

    fn synthetic_store(hubs: usize, platforms: usize, cards: usize, persons: usize) -> GraphStore {
        let mut doc = VaultDocument {
            meta: VaultMeta {
                version: "1.0".to_string(),
                vault_id: "vault-synthetic-perf".to_string(),
                updated_at: 0,
                cold_blobs_index: Default::default(),
            },
            nodes: Vec::new(),
            edges: Vec::new(),
        };

        for index in 0..hubs {
            doc.nodes.push(VaultNode {
                id: format!("node_email_{index}"),
                node_type: NodeType::Email,
                label: format!("user{index}@example.com"),
                alias_l0: format!("Email_{index}"),
                status: if index % 25 == 0 {
                    AccountStatus::Out
                } else {
                    AccountStatus::Active
                },
                isolation_group: None,
                region_tag: Some("US".to_string()),
                attrs: HashMap::new(),
                cold_ref: None,
            });
        }
        for index in 0..platforms {
            doc.nodes.push(VaultNode {
                id: format!("node_plat_{index}"),
                node_type: NodeType::Platform,
                label: format!("Platform {index}"),
                alias_l0: format!("Plat_{index}"),
                status: AccountStatus::Active,
                isolation_group: None,
                region_tag: None,
                attrs: HashMap::new(),
                cold_ref: None,
            });
        }
        for index in 0..cards {
            doc.nodes.push(VaultNode {
                id: format!("node_card_{index}"),
                node_type: NodeType::Card,
                label: format!("Test Visa *{:04} (Synthetic)", 4829 + index),
                alias_l0: format!("Card_{index}"),
                status: AccountStatus::Active,
                isolation_group: Some(format!("group_{}", index % 10)),
                region_tag: None,
                attrs: HashMap::new(),
                cold_ref: None,
            });
        }
        for index in 0..persons {
            doc.nodes.push(VaultNode {
                id: format!("node_person_{index}"),
                node_type: NodeType::Person,
                label: format!("Person {index}"),
                alias_l0: format!("User_{index}"),
                status: AccountStatus::Active,
                isolation_group: None,
                region_tag: None,
                attrs: HashMap::new(),
                cold_ref: None,
            });
        }

        for hub_index in 0..hubs {
            for platform_index in 0..platforms {
                doc.edges.push(VaultEdge {
                    id: format!("edge_{hub_index}_{platform_index}"),
                    source_hub_id: format!("node_email_{hub_index}"),
                    platform_id: format!("node_plat_{platform_index}"),
                    linked_asset_ids: vec![
                        format!("node_card_{}", hub_index % cards),
                        format!("node_card_{}", (hub_index + 7) % cards),
                        format!("node_person_{}", hub_index % persons),
                    ],
                    status: AccountStatus::Active,
                    account_meta: AccountMeta {
                        username: Some(format!("user{hub_index}_plat{platform_index}")),
                        notes: None,
                        ..Default::default()
                    },
                    incidents: Vec::new(),
                    runtime_secrets: Vec::new(),
                    session_binding: None,
                });
            }
        }

        GraphStore::from_doc(doc)
    }
}
