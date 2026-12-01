//! WO-003 AI/导入零直写闸：内存暂存箱 + 人类审核后合库。
//!
//! 解析器与外部 Agent 只能把 `MutationProposal` 放进这里；
//! 只有收到 `StagingResolveAction::Commit` 才允许改动 `GraphStore` 并落盘。

use std::collections::{HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::graph::GraphStore;
use crate::core::models::{
    ItemSelection, MutationProposal, StagingResolveAction, StagingResolveResult, VaultDocument,
    VaultEdge, VaultNode,
};
use crate::core::storage::VaultStorage;

/// `recent` 裁决台账上限（仅内存）。
const RECENT_LIMIT: usize = 256;

/// 单次裁决的幂等重放记录。
#[derive(Debug, Clone)]
struct ResolutionRecord {
    proposal_id: String,
    action: StagingResolveAction,
    fingerprint: String,
    result: StagingResolveResult,
}

/// 待人类审核的提案队列（纯内存，重启即清空）。
#[derive(Default)]
pub struct StagingInbox {
    proposals: Vec<MutationProposal>,
    /// 已裁决的提案 ID：外部再次 `push` 同 ID 一律拒绝，防旧幽灵草稿复活。
    sealed: HashSet<String>,
    /// 最近裁决台账（有界），用于同指纹幂等重放与 `[committed|discarded]` 分流。
    recent: VecDeque<ResolutionRecord>,
}

impl StagingInbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// 入箱；同一提案 ID 覆盖，避免重复提交产生双份审核条目。
    /// 已裁决（sealed）的 ID 拒绝覆写，防止交付后旧草稿复活。
    pub fn push(&mut self, proposal: MutationProposal) -> Result<(), String> {
        if self.sealed.contains(&proposal.id) {
            return Err(format!("draft_sealed:{}", proposal.id));
        }
        self.insert_unchecked(proposal);
        Ok(())
    }

    /// 槽位覆写：内部残余回槽绕过 `sealed` 检查（对外 `push` 仍受封存约束）。
    fn insert_unchecked(&mut self, proposal: MutationProposal) {
        if let Some(slot) = self
            .proposals
            .iter_mut()
            .find(|existing| existing.id == proposal.id)
        {
            *slot = proposal;
        } else {
            self.proposals.push(proposal);
        }
    }

    pub fn list(&self) -> Vec<MutationProposal> {
        self.proposals.clone()
    }

    /// 裁决：`commit` 才合并并落盘；`discard` 只出箱，绝不触碰主库与存储。
    ///
    /// `selection` 省略/`None` 表示全提案提交（旧行为）；`Some` 时仅提交选集 +
    /// 依赖闭包，残余条目保留在原 `proposal_id` 槽位。同指纹重放直接返回原结果。
    pub fn resolve(
        &mut self,
        proposal_id: &str,
        action: StagingResolveAction,
        selection: Option<ItemSelection>,
        store: &mut GraphStore,
        storage: &dyn VaultStorage,
    ) -> Result<StagingResolveResult, String> {
        let normalized = selection.map(|sel| ItemSelection {
            node_ids: dedupe_ids(sel.node_ids),
            edge_ids: dedupe_ids(sel.edge_ids),
        });
        let fingerprint = fingerprint_of(&normalized);

        // 真幂等重放：不改主库、不改暂存箱，直接返回历史结果。
        if let Some(record) = self.recent.iter().rev().find(|record| {
            record.proposal_id == proposal_id
                && record.action == action
                && record.fingerprint == fingerprint
        }) {
            return Ok(record.result);
        }

        let Some(index) = self
            .proposals
            .iter()
            .position(|proposal| proposal.id == proposal_id)
        else {
            let branch = self
                .recent
                .iter()
                .rev()
                .find(|record| record.proposal_id == proposal_id)
                .map(|record| match record.action {
                    StagingResolveAction::Commit => "committed",
                    StagingResolveAction::Discard => "discarded",
                })
                .unwrap_or("unknown");
            return Err(format!("proposal not found: {proposal_id} [{branch}]"));
        };

        match action {
            StagingResolveAction::Discard => {
                if let Some(sel) = &normalized {
                    if !sel.node_ids.is_empty() || !sel.edge_ids.is_empty() {
                        return Err("selection_not_supported_for_discard".to_string());
                    }
                }
                self.proposals.remove(index);
                let result = StagingResolveResult {
                    merged: false,
                    applied_nodes: 0,
                    applied_edges: 0,
                    remaining_items: 0,
                };
                self.seal_and_record(proposal_id, action, fingerprint, result);
                Ok(result)
            }
            StagingResolveAction::Commit => {
                let proposal = self.proposals[index].clone();
                let snapshot = store.to_doc();
                let narrowed = match &normalized {
                    Some(sel) if sel.node_ids.is_empty() && sel.edge_ids.is_empty() => {
                        return Err("selection_empty".to_string());
                    }
                    Some(sel) => narrow_proposal(&proposal, sel, &snapshot)?,
                    None => proposal.clone(),
                };
                if let Err(err) = commit(&mut *store, storage, &narrowed, &snapshot) {
                    *store = GraphStore::from_doc(snapshot);
                    return Err(err);
                }
                let applied_nodes = narrowed.add_nodes.len() + narrowed.update_nodes.len();
                let applied_edges = narrowed.add_edges.len() + narrowed.update_edges.len();
                let remaining_items = self.apply_residual(index, &narrowed);
                let result = StagingResolveResult {
                    merged: true,
                    applied_nodes,
                    applied_edges,
                    remaining_items,
                };
                self.seal_and_record(proposal_id, action, fingerprint, result);
                Ok(result)
            }
        }
    }

    /// 从原提案剔除本次已提交条目，残余留在原槽；四表全空则出箱。
    fn apply_residual(&mut self, index: usize, narrowed: &MutationProposal) -> usize {
        let committed_nodes: HashSet<&str> = narrowed
            .add_nodes
            .iter()
            .chain(narrowed.update_nodes.iter())
            .map(|node| node.id.as_str())
            .collect();
        let committed_edges: HashSet<&str> = narrowed
            .add_edges
            .iter()
            .chain(narrowed.update_edges.iter())
            .map(|edge| edge.id.as_str())
            .collect();
        let remaining_items = {
            let slot = &mut self.proposals[index];
            slot.add_nodes
                .retain(|node| !committed_nodes.contains(node.id.as_str()));
            slot.update_nodes
                .retain(|node| !committed_nodes.contains(node.id.as_str()));
            slot.add_edges
                .retain(|edge| !committed_edges.contains(edge.id.as_str()));
            slot.update_edges
                .retain(|edge| !committed_edges.contains(edge.id.as_str()));
            slot.add_nodes.len()
                + slot.update_nodes.len()
                + slot.add_edges.len()
                + slot.update_edges.len()
        };
        if remaining_items == 0 {
            self.proposals.remove(index);
        }
        remaining_items
    }

    fn seal_and_record(
        &mut self,
        proposal_id: &str,
        action: StagingResolveAction,
        fingerprint: String,
        result: StagingResolveResult,
    ) {
        self.sealed.insert(proposal_id.to_string());
        self.recent.push_back(ResolutionRecord {
            proposal_id: proposal_id.to_string(),
            action,
            fingerprint,
            result,
        });
        while self.recent.len() > RECENT_LIMIT {
            self.recent.pop_front();
        }
    }
}

/// 去重并保留首次出现顺序。
fn dedupe_ids(ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut deduped = Vec::with_capacity(ids.len());
    for id in ids {
        if seen.insert(id.clone()) {
            deduped.push(id);
        }
    }
    deduped
}

/// 与前端 Mock 相同口径：空选集/缺省统一记 `full`，其余按排序后的 ID 记账。
fn fingerprint_of(selection: &Option<ItemSelection>) -> String {
    match selection {
        None => "full".to_string(),
        Some(sel) if sel.node_ids.is_empty() && sel.edge_ids.is_empty() => "full".to_string(),
        Some(sel) => {
            let mut nodes = sel.node_ids.clone();
            nodes.sort();
            let mut edges = sel.edge_ids.clone();
            edges.sort();
            format!("nodes:{}|edges:{}", nodes.join(","), edges.join(","))
        }
    }
}

fn proposal_node<'a>(proposal: &'a MutationProposal, id: &str) -> Option<&'a VaultNode> {
    proposal
        .update_nodes
        .iter()
        .find(|node| node.id == id)
        .or_else(|| proposal.add_nodes.iter().find(|node| node.id == id))
}

fn proposal_edge<'a>(proposal: &'a MutationProposal, id: &str) -> Option<&'a VaultEdge> {
    proposal
        .update_edges
        .iter()
        .find(|edge| edge.id == id)
        .or_else(|| proposal.add_edges.iter().find(|edge| edge.id == id))
}

/// 将选集 + 依赖闭包裁剪为可提交子提案；未知 ID / dangling FK 在触碰主库前报错。
fn narrow_proposal(
    proposal: &MutationProposal,
    selection: &ItemSelection,
    snapshot: &VaultDocument,
) -> Result<MutationProposal, String> {
    for id in &selection.node_ids {
        if proposal_node(proposal, id).is_none() {
            return Err(format!("selection_unknown:node:{id}"));
        }
    }
    for id in &selection.edge_ids {
        if proposal_edge(proposal, id).is_none() {
            return Err(format!("selection_unknown:edge:{id}"));
        }
    }

    let mut selected_nodes: HashSet<String> = selection.node_ids.iter().cloned().collect();
    for edge_id in &selection.edge_ids {
        let edge = proposal_edge(proposal, edge_id)
            .expect("edge id validated as part of this proposal above");
        for reference in std::iter::once(&edge.source_hub_id)
            .chain(std::iter::once(&edge.platform_id))
            .chain(edge.linked_asset_ids.iter())
        {
            if proposal_node(proposal, reference.as_str()).is_some() {
                selected_nodes.insert(reference.to_string());
            }
        }
    }

    let mut narrowed = proposal.clone();
    narrowed.add_nodes.clear();
    narrowed.update_nodes.clear();
    narrowed.add_edges.clear();
    narrowed.update_edges.clear();
    narrowed.add_nodes.extend(
        proposal
            .add_nodes
            .iter()
            .filter(|node| selected_nodes.contains(&node.id))
            .cloned(),
    );
    narrowed.update_nodes.extend(
        proposal
            .update_nodes
            .iter()
            .filter(|node| selected_nodes.contains(&node.id))
            .cloned(),
    );
    narrowed.add_edges.extend(
        proposal
            .add_edges
            .iter()
            .filter(|edge| selection.edge_ids.contains(&edge.id))
            .cloned(),
    );
    narrowed.update_edges.extend(
        proposal
            .update_edges
            .iter()
            .filter(|edge| selection.edge_ids.contains(&edge.id))
            .cloned(),
    );

    let narrowed_node_ids: HashSet<&str> = narrowed
        .add_nodes
        .iter()
        .chain(narrowed.update_nodes.iter())
        .map(|node| node.id.as_str())
        .collect();
    let main_node_ids: HashSet<&str> = snapshot.nodes.iter().map(|node| node.id.as_str()).collect();
    for edge in narrowed
        .add_edges
        .iter()
        .chain(narrowed.update_edges.iter())
    {
        for reference in std::iter::once(&edge.source_hub_id)
            .chain(std::iter::once(&edge.platform_id))
            .chain(edge.linked_asset_ids.iter())
        {
            if !narrowed_node_ids.contains(reference.as_str())
                && !main_node_ids.contains(reference.as_str())
            {
                return Err(format!(
                    "selection_dangling_ref:edge:{}:{reference}",
                    edge.id
                ));
            }
        }
    }

    Ok(narrowed)
}

fn commit(
    store: &mut GraphStore,
    storage: &dyn VaultStorage,
    proposal: &MutationProposal,
    snapshot: &VaultDocument,
) -> Result<(), String> {
    for node in &proposal.add_nodes {
        store.upsert_node(node.clone())?;
    }
    for node in &proposal.update_nodes {
        merge_node(store, node, snapshot)?;
    }
    for edge in &proposal.add_edges {
        store.upsert_edge(edge.clone())?;
    }
    for edge in &proposal.update_edges {
        merge_edge(store, edge, snapshot)?;
    }

    let mut doc = store.to_doc();
    doc.meta.updated_at = unix_millis();
    storage.save(&doc)?;
    // `GraphStore` 未暴露 meta setter，重建一次以固化写入时间戳（索引重建幂等）。
    *store = GraphStore::from_doc(doc);
    Ok(())
}

/// 更新节点：保留主库已有 attrs 与更严重的状态，再整条覆盖。
fn merge_node(
    store: &mut GraphStore,
    incoming: &VaultNode,
    snapshot: &VaultDocument,
) -> Result<(), String> {
    let mut node = incoming.clone();
    if let Some(existing) = snapshot.nodes.iter().find(|item| item.id == incoming.id) {
        for (key, value) in &existing.attrs {
            node.attrs
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        node.status = existing.status.keep_worst(node.status);
    }
    store.upsert_node(node)?;
    Ok(())
}

/// 更新边：合并资产引用（去重）并保留更严重状态。
fn merge_edge(
    store: &mut GraphStore,
    incoming: &VaultEdge,
    snapshot: &VaultDocument,
) -> Result<(), String> {
    let mut edge = incoming.clone();
    if let Some(existing) = snapshot.edges.iter().find(|item| item.id == incoming.id) {
        edge.status = existing.status.keep_worst(edge.status);
        for asset in &existing.linked_asset_ids {
            if !edge.linked_asset_ids.iter().any(|item| item == asset) {
                edge.linked_asset_ids.push(asset.clone());
            }
        }
        if edge.account_meta.notes.is_none() {
            edge.account_meta.notes = existing.account_meta.notes.clone();
        }
    }
    store.upsert_edge(edge)?;
    Ok(())
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{
        AccountMeta, AccountStatus, NodeType, ProposalSource, SuggestedColumnKind, TablePreview,
        VaultNode,
    };
    use crate::core::storage::PlainSandboxStorage;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn sandbox_path() -> PathBuf {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after epoch")
            .as_nanos();
        let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("anchor_vault_staging_{stamp}_{seq}.json"))
    }

    fn node(id: &str, label: &str, status: AccountStatus) -> VaultNode {
        VaultNode {
            id: id.to_string(),
            node_type: NodeType::Email,
            label: label.to_string(),
            alias_l0: "e***".to_string(),
            status,
            isolation_group: None,
            region_tag: None,
            attrs: HashMap::new(),
            cold_ref: None,
        }
    }

    fn proposal(id: &str, nodes: Vec<VaultNode>, edges: Vec<VaultEdge>) -> MutationProposal {
        proposal_with(id, nodes, Vec::new(), edges, Vec::new())
    }

    fn proposal_with(
        id: &str,
        add_nodes: Vec<VaultNode>,
        update_nodes: Vec<VaultNode>,
        add_edges: Vec<VaultEdge>,
        update_edges: Vec<VaultEdge>,
    ) -> MutationProposal {
        MutationProposal {
            id: id.to_string(),
            source: ProposalSource::ExcelImport,
            summary: "test proposal".to_string(),
            created_at: 1,
            add_nodes,
            update_nodes,
            add_edges,
            update_edges,
            warnings: Vec::new(),
        }
    }

    fn platform_node(id: &str, label: &str) -> VaultNode {
        let mut node = node(id, label, AccountStatus::Active);
        node.node_type = NodeType::Platform;
        node
    }

    fn edge_fixture(id: &str, hub: &str, platform: &str) -> VaultEdge {
        VaultEdge {
            id: id.to_string(),
            source_hub_id: hub.to_string(),
            platform_id: platform.to_string(),
            linked_asset_ids: Vec::new(),
            status: AccountStatus::Active,
            account_meta: AccountMeta::default(),
            incidents: Vec::new(),
            runtime_secrets: Vec::new(),
            session_binding: None,
        }
    }

    fn seeded_store(nodes: Vec<VaultNode>, edges: Vec<VaultEdge>) -> GraphStore {
        let mut doc = PlainSandboxStorage::empty_document();
        doc.nodes = nodes;
        doc.edges = edges;
        GraphStore::from_doc(doc)
    }

    /// 只读失败注入：任何 `save` 必须回滚，不允许“内存成功、磁盘失败”。
    struct FailingStorage;

    impl VaultStorage for FailingStorage {
        fn load(&self) -> Result<VaultDocument, String> {
            Ok(PlainSandboxStorage::empty_document())
        }

        fn save(&self, _doc: &VaultDocument) -> Result<(), String> {
            Err("simulated save failure".to_string())
        }
    }

    #[test]
    fn commit_merges_and_persists_then_reloads_identically() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        let email = node("node_email_a", "a@example.com", AccountStatus::Out);
        let platform = VaultNode {
            id: "node_plat_ms".to_string(),
            node_type: NodeType::Platform,
            label: "微软".to_string(),
            alias_l0: "微软".to_string(),
            status: AccountStatus::Active,
            isolation_group: None,
            region_tag: None,
            attrs: HashMap::new(),
            cold_ref: None,
        };
        let edge = VaultEdge {
            id: "edge_a_ms".to_string(),
            source_hub_id: "node_email_a".to_string(),
            platform_id: "node_plat_ms".to_string(),
            linked_asset_ids: Vec::new(),
            status: AccountStatus::Out,
            account_meta: AccountMeta::default(),
            incidents: Vec::new(),
            runtime_secrets: Vec::new(),
            session_binding: None,
        };
        inbox
            .push(proposal("proposal_1", vec![email, platform], vec![edge]))
            .expect("fresh proposal must be accepted");
        assert_eq!(inbox.list().len(), 1);

        let result = inbox
            .resolve(
                "proposal_1",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect("commit must succeed");
        assert!(result.merged);
        assert!(inbox.list().is_empty(), "合库后提案必须出箱");
        assert_eq!(store.node_count(), 2);
        assert_eq!(store.edge_count(), 1);
        assert_eq!(
            store.node("node_email_a").unwrap().status,
            AccountStatus::Out
        );

        let reloaded = storage.load().expect("persisted sandbox must load");
        assert_eq!(reloaded.nodes.len(), store.node_count());
        assert_eq!(reloaded.edges.len(), store.edge_count());
        assert!(reloaded.meta.updated_at > 0, "落盘必须刷新 updated_at");
        assert_eq!(
            reloaded
                .nodes
                .iter()
                .find(|item| item.id == "node_email_a")
                .unwrap()
                .status,
            AccountStatus::Out
        );
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn discard_leaves_store_and_storage_untouched() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "proposal_2",
                vec![node("node_email_b", "b@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .expect("fresh proposal must be accepted");

        let result = inbox
            .resolve(
                "proposal_2",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .expect("discard must succeed");
        assert!(!result.merged);
        assert!(inbox.list().is_empty());
        assert_eq!(store.node_count(), 0, "discard 不得改动主库");
        assert!(!path.exists(), "discard 不得写盘");
    }

    #[test]
    fn commit_rolls_back_on_invalid_payload_and_keeps_proposal() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        // 非法 ID：graph 校验必须拒绝，且不得留下半成品节点。
        inbox
            .push(proposal(
                "proposal_3",
                vec![
                    node("node_email_ok", "ok@example.com", AccountStatus::Active),
                    node("node_EMAIL_BAD", "bad@example.com", AccountStatus::Active),
                ],
                Vec::new(),
            ))
            .expect("fresh proposal must be accepted");

        let err = inbox
            .resolve(
                "proposal_3",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect_err("非法节点必须整单失败");
        assert!(err.contains("node.id must match"));
        assert_eq!(store.node_count(), 0, "失败必须整单回滚");
        assert_eq!(inbox.list().len(), 1, "失败提案保留待人类修正");
        assert!(!path.exists());

        // 未知提案 ID 必须报错而不是静默成功。
        let missing = inbox
            .resolve(
                "proposal_missing",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect_err("未知提案必须报错");
        assert!(missing.contains("proposal not found"));
        assert!(missing.contains("[unknown]"));
    }

    #[test]
    fn contract_types_roundtrip_through_json() {
        let preview = TablePreview {
            headers: vec!["邮箱".to_string()],
            sample_rows: vec![vec!["a@example.com".to_string()]],
            total_rows: 1,
            suggested_mapping: HashMap::from([("邮箱".to_string(), SuggestedColumnKind::Email)]),
        };
        let json = serde_json::to_value(&preview).unwrap();
        assert_eq!(json["suggested_mapping"]["邮箱"], "email");
        let parsed: TablePreview = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, preview);

        let args: crate::core::models::CreateProposalArgs =
            serde_json::from_str(r#"{"mode":"paste","raw_text":"a@example.com"}"#).unwrap();
        assert_eq!(
            args,
            crate::core::models::CreateProposalArgs::Paste {
                raw_text: "a@example.com".to_string()
            }
        );
        let table_args: crate::core::models::CreateProposalArgs = serde_json::from_str(
            r#"{"mode":"table","file_path":"a.csv","mapping":{"邮箱":"email"}}"#,
        )
        .unwrap();
        assert!(matches!(
            table_args,
            crate::core::models::CreateProposalArgs::Table { .. }
        ));

        let result: StagingResolveResult = serde_json::from_str(r#"{"merged":true}"#).unwrap();
        assert!(result.merged);
        let action: StagingResolveAction = serde_json::from_str(r#""discard""#).unwrap();
        assert_eq!(action, StagingResolveAction::Discard);
    }

    // --- T0：旧 JSON / 缺省选集兼容 ---

    #[test]
    fn t0_legacy_result_json_defaults_and_null_selection_equals_omitted() {
        let legacy: StagingResolveResult = serde_json::from_str(r#"{"merged":true}"#).unwrap();
        assert_eq!(
            legacy,
            StagingResolveResult {
                merged: true,
                applied_nodes: 0,
                applied_edges: 0,
                remaining_items: 0,
            }
        );
        let null_selection: Option<ItemSelection> = serde_json::from_str("null").unwrap();
        assert_eq!(null_selection, None);

        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "proposal_omitted",
                vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        let omitted = inbox
            .resolve(
                "proposal_omitted",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        inbox
            .push(proposal(
                "proposal_null",
                vec![node("node_email_b", "b@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        let explicit_null = inbox
            .resolve(
                "proposal_null",
                StagingResolveAction::Commit,
                null_selection,
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(omitted, explicit_null);
        assert_eq!(omitted.applied_nodes, 1);
        assert_eq!(omitted.remaining_items, 0);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn t0_discard_accepts_empty_selection_but_rejects_non_empty() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "proposal_empty_discard",
                vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        let result = inbox
            .resolve(
                "proposal_empty_discard",
                StagingResolveAction::Discard,
                Some(ItemSelection::default()),
                &mut store,
                &storage,
            )
            .unwrap();
        assert!(!result.merged);
        assert!(inbox.list().is_empty());

        inbox
            .push(proposal(
                "proposal_bad_discard",
                vec![node("node_email_b", "b@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        let err = inbox
            .resolve(
                "proposal_bad_discard",
                StagingResolveAction::Discard,
                Some(ItemSelection {
                    node_ids: vec!["node_email_b".to_string()],
                    edge_ids: Vec::new(),
                }),
                &mut store,
                &storage,
            )
            .expect_err("discard 携带非空 selection 必须拒绝");
        assert_eq!(err, "selection_not_supported_for_discard");
        assert_eq!(inbox.list().len(), 1, "拒绝后提案必须原样保留");
        std::fs::remove_file(path).ok();
    }

    // --- T1：部分提交 / 纯更新 ---

    #[test]
    fn t1a_shared_platform_selection_keeps_residual_then_deep_equals_full_commit() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        let full = proposal(
            "ghost:s:1",
            vec![
                node("node_email_a", "a@example.com", AccountStatus::Out),
                node("node_email_b", "b@example.com", AccountStatus::Active),
                platform_node("node_plat_ms", "微软"),
            ],
            vec![
                edge_fixture("edge_a_ms", "node_email_a", "node_plat_ms"),
                edge_fixture("edge_b_ms", "node_email_b", "node_plat_ms"),
            ],
        );
        inbox.push(full.clone()).unwrap();

        let partial = inbox
            .resolve(
                "ghost:s:1",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: Vec::new(),
                    edge_ids: vec!["edge_a_ms".to_string()],
                }),
                &mut store,
                &storage,
            )
            .unwrap();
        assert!(partial.merged);
        assert_eq!(partial.applied_nodes, 2, "边闭包带入 email_a + platform");
        assert_eq!(partial.applied_edges, 1);
        assert_eq!(partial.remaining_items, 2);
        assert_eq!(inbox.list().len(), 1);
        assert_eq!(inbox.list()[0].id, "ghost:s:1");
        assert_eq!(inbox.list()[0].add_nodes.len(), 1);
        assert_eq!(inbox.list()[0].add_nodes[0].id, "node_email_b");
        assert_eq!(inbox.list()[0].add_edges.len(), 1);
        assert_eq!(inbox.list()[0].add_edges[0].id, "edge_b_ms");
        assert_eq!(store.node_count(), 2);

        let residual = inbox
            .resolve(
                "ghost:s:1",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(residual.remaining_items, 0);
        assert!(inbox.list().is_empty(), "残余清零后必须出箱");

        let mut reference_store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut reference_inbox = StagingInbox::new();
        let reference_path = sandbox_path();
        let reference_storage = PlainSandboxStorage::new(reference_path.clone());
        reference_inbox.push(full).unwrap();
        reference_inbox
            .resolve(
                "ghost:s:1",
                StagingResolveAction::Commit,
                None,
                &mut reference_store,
                &reference_storage,
            )
            .unwrap();
        let committed = store.to_doc();
        let reference = reference_store.to_doc();
        assert_eq!(committed.nodes, reference.nodes, "节点集需与全量提交深等");
        assert_eq!(committed.edges, reference.edges, "边集需与全量提交深等");

        let reloaded = PlainSandboxStorage::new(path.clone()).load().unwrap();
        assert_eq!(reloaded, committed, "磁盘重读必须与内存逐字节一致");
        std::fs::remove_file(path).ok();
        std::fs::remove_file(reference_path).ok();
    }

    #[test]
    fn t1b_pure_update_counts_one_but_total_and_attrs_stay() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut existing = node("node_email_a", "old@example.com", AccountStatus::Out);
        existing
            .attrs
            .insert("handle".to_string(), "old".to_string());
        existing.attrs.insert("kept".to_string(), "yes".to_string());
        let mut store = seeded_store(vec![existing], Vec::new());
        let before_total = store.node_count() + store.edge_count();

        let mut incoming = node("node_email_a", "new@example.com", AccountStatus::Active);
        incoming
            .attrs
            .insert("handle".to_string(), "new".to_string());
        incoming.attrs.insert("extra".to_string(), "x".to_string());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal_with(
                "ghost:s:2",
                Vec::new(),
                vec![incoming],
                Vec::new(),
                Vec::new(),
            ))
            .unwrap();

        let result = inbox
            .resolve(
                "ghost:s:2",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: vec!["node_email_a".to_string()],
                    edge_ids: Vec::new(),
                }),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(result.applied_nodes, 1);
        assert_eq!(result.applied_edges, 0);
        assert_eq!(result.remaining_items, 0);
        assert_eq!(store.node_count() + store.edge_count(), before_total);
        let merged = store.node("node_email_a").unwrap();
        assert_eq!(merged.label, "new@example.com");
        assert_eq!(
            merged.attrs.get("handle").map(String::as_str),
            Some("new"),
            "显式更新字段以提案为准"
        );
        assert_eq!(
            merged.attrs.get("kept").map(String::as_str),
            Some("yes"),
            "提案未覆盖的原 attrs 必须保留"
        );
        assert_eq!(merged.attrs.get("extra").map(String::as_str), Some("x"));
        assert_eq!(merged.status, AccountStatus::Out, "严重度只升不降");
        std::fs::remove_file(path).ok();
    }

    // --- T2：选集校验失败不落任何副作用 ---

    #[test]
    fn t2_selection_errors_leave_store_inbox_and_disk_untouched() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "ghost:s:3",
                vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
                vec![edge_fixture(
                    "edge_a_missing",
                    "node_email_a",
                    "node_plat_missing",
                )],
            ))
            .unwrap();
        let baseline_doc = serde_json::to_vec(&store.to_doc()).unwrap();
        let baseline_inbox = inbox.list();

        let unknown = inbox
            .resolve(
                "ghost:s:3",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: vec!["node_nope".to_string()],
                    edge_ids: Vec::new(),
                }),
                &mut store,
                &storage,
            )
            .expect_err("未知节点必须报错");
        assert_eq!(unknown, "selection_unknown:node:node_nope");

        let unknown_edge = inbox
            .resolve(
                "ghost:s:3",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: Vec::new(),
                    edge_ids: vec!["edge_nope".to_string()],
                }),
                &mut store,
                &storage,
            )
            .expect_err("未知边必须报错");
        assert_eq!(unknown_edge, "selection_unknown:edge:edge_nope");

        let empty = inbox
            .resolve(
                "ghost:s:3",
                StagingResolveAction::Commit,
                Some(ItemSelection::default()),
                &mut store,
                &storage,
            )
            .expect_err("空选集必须报错");
        assert_eq!(empty, "selection_empty");

        let dangling = inbox
            .resolve(
                "ghost:s:3",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: Vec::new(),
                    edge_ids: vec!["edge_a_missing".to_string()],
                }),
                &mut store,
                &storage,
            )
            .expect_err("dangling FK 必须报错");
        assert_eq!(
            dangling,
            "selection_dangling_ref:edge:edge_a_missing:node_plat_missing"
        );

        assert_eq!(
            serde_json::to_vec(&store.to_doc()).unwrap(),
            baseline_doc,
            "失败路径禁止改动主库"
        );
        assert_eq!(inbox.list(), baseline_inbox, "失败路径禁止改动暂存箱");
        assert!(!path.exists(), "失败路径禁止写盘");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn t2_duplicate_selection_ids_dedupe_and_commit_once() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "ghost:s:4",
                vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        let result = inbox
            .resolve(
                "ghost:s:4",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: vec!["node_email_a".to_string(), "node_email_a".to_string()],
                    edge_ids: Vec::new(),
                }),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(result.applied_nodes, 1);
        assert_eq!(store.node_count(), 1);
        std::fs::remove_file(path).ok();
    }

    // --- T3：落盘失败快照回滚，不 seal ---

    #[test]
    fn t3_storage_failure_rolls_back_and_does_not_seal() {
        let storage = FailingStorage;
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        let snapshot = proposal(
            "ghost:s:5",
            vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
            Vec::new(),
        );
        inbox.push(snapshot.clone()).unwrap();
        let baseline = serde_json::to_vec(&store.to_doc()).unwrap();

        let err = inbox
            .resolve(
                "ghost:s:5",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect_err("落盘失败必须整单回滚");
        assert!(err.contains("simulated save failure"));
        assert_eq!(serde_json::to_vec(&store.to_doc()).unwrap(), baseline);
        assert_eq!(inbox.list(), vec![snapshot.clone()], "暂存箱不得收缩");
        inbox
            .push(snapshot)
            .expect("失败未 seal，同 ID 应仍可重新入箱");
    }

    // --- T4：draft_id 覆写 / 封存 / 按槽计数 ---

    #[test]
    fn t4_same_draft_id_recompute_keeps_one_slot_and_seals_after_resolve() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        for count in 1..=3 {
            let nodes: Vec<VaultNode> = (0..count)
                .map(|index| {
                    node(
                        &format!("node_email_{index}"),
                        &format!("user{index}@example.com"),
                        AccountStatus::Active,
                    )
                })
                .collect();
            inbox
                .push(proposal("ghost:s:6", nodes, Vec::new()))
                .unwrap();
            assert_eq!(inbox.list().len(), 1, "同 draft_id 必须恒为 1 条");
        }
        assert_eq!(inbox.list()[0].add_nodes.len(), 3, "槽位保留最后一次内容");

        let discard = inbox
            .resolve(
                "ghost:s:6",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        assert!(!discard.merged);
        let err = inbox
            .push(proposal(
                "ghost:s:6",
                vec![node(
                    "node_email_late",
                    "late@example.com",
                    AccountStatus::Active,
                )],
                Vec::new(),
            ))
            .expect_err("丢弃后旧 draft_id 必须封存");
        assert_eq!(err, "draft_sealed:ghost:s:6");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn t4_overwritten_slot_then_frontend_cancel_counts_per_slot() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "ghost:s:7",
                vec![node("node_email_a", "a@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        // 第二次重算覆写槽位（前端尚未确认）。
        inbox
            .push(proposal(
                "ghost:s:7",
                vec![
                    node("node_email_a", "a@example.com", AccountStatus::Active),
                    node("node_email_b", "b@example.com", AccountStatus::Active),
                ],
                Vec::new(),
            ))
            .unwrap();
        inbox
            .push(proposal(
                "proposal_second",
                vec![node("node_email_c", "c@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();

        // 前端取消只丢弃本地预览，不调用 resolve：槽位必须保持 Rust 最后一次覆写。
        let listed = inbox.list();
        assert_eq!(listed.len(), 2);
        let ghost = listed.iter().find(|item| item.id == "ghost:s:7").unwrap();
        assert_eq!(ghost.add_nodes.len(), 2);
        let second = listed
            .iter()
            .find(|item| item.id == "proposal_second")
            .unwrap();
        assert_eq!(second.add_nodes.len(), 1);

        inbox
            .resolve(
                "ghost:s:7",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        let remaining = inbox.list();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "proposal_second");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn t4_partial_commit_seals_old_draft_id_while_keeping_residual() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "ghost:s:10",
                vec![
                    node("node_email_a", "a@example.com", AccountStatus::Active),
                    node("node_email_b", "b@example.com", AccountStatus::Active),
                ],
                Vec::new(),
            ))
            .unwrap();
        let partial = inbox
            .resolve(
                "ghost:s:10",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: vec!["node_email_a".to_string()],
                    edge_ids: Vec::new(),
                }),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(partial.remaining_items, 1);
        assert_eq!(inbox.list().len(), 1, "残余必须留在原槽");

        let err = inbox
            .push(proposal(
                "ghost:s:10",
                vec![node("node_email_c", "c@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .expect_err("部分提交后旧 draft_id 必须封存");
        assert_eq!(err, "draft_sealed:ghost:s:10");
        let residual = inbox.list();
        assert_eq!(residual.len(), 1);
        assert_eq!(residual[0].add_nodes[0].id, "node_email_b");
        std::fs::remove_file(path).ok();
    }

    // --- T5：幂等重放与三分支错误区分 ---

    #[test]
    fn t5_partial_then_residual_then_replay_and_branch_errors() {
        let path = sandbox_path();
        let storage = PlainSandboxStorage::new(path.clone());
        let mut store = GraphStore::from_doc(PlainSandboxStorage::empty_document());
        let mut inbox = StagingInbox::new();
        inbox
            .push(proposal(
                "ghost:s:8",
                vec![
                    node("node_email_a", "a@example.com", AccountStatus::Active),
                    node("node_email_b", "b@example.com", AccountStatus::Active),
                    platform_node("node_plat_ms", "微软"),
                ],
                vec![
                    edge_fixture("edge_a_ms", "node_email_a", "node_plat_ms"),
                    edge_fixture("edge_b_ms", "node_email_b", "node_plat_ms"),
                ],
            ))
            .unwrap();
        let selection_a = ItemSelection {
            node_ids: Vec::new(),
            edge_ids: vec!["edge_a_ms".to_string()],
        };
        let first = inbox
            .resolve(
                "ghost:s:8",
                StagingResolveAction::Commit,
                Some(selection_a.clone()),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(first.remaining_items, 2);

        let second = inbox
            .resolve(
                "ghost:s:8",
                StagingResolveAction::Commit,
                Some(ItemSelection {
                    node_ids: Vec::new(),
                    edge_ids: vec!["edge_b_ms".to_string()],
                }),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(second.remaining_items, 0);
        let after_residual_doc = serde_json::to_vec(&store.to_doc()).unwrap();
        let after_residual_counts = (store.node_count(), store.edge_count());

        let replay = inbox
            .resolve(
                "ghost:s:8",
                StagingResolveAction::Commit,
                Some(selection_a),
                &mut store,
                &storage,
            )
            .unwrap();
        assert_eq!(replay, first, "同指纹重放必须返回原结果");
        assert_eq!(
            serde_json::to_vec(&store.to_doc()).unwrap(),
            after_residual_doc,
            "重放禁止改动主库"
        );
        assert_eq!(
            (store.node_count(), store.edge_count()),
            after_residual_counts,
            "重放计数不得上涨"
        );
        assert!(inbox.list().is_empty());

        let committed_branch = inbox
            .resolve(
                "ghost:s:8",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .expect_err("已提交 ID 再丢弃必须分流提示");
        assert_eq!(
            committed_branch,
            "proposal not found: ghost:s:8 [committed]"
        );

        inbox
            .push(proposal(
                "ghost:s:9",
                vec![node("node_email_c", "c@example.com", AccountStatus::Active)],
                Vec::new(),
            ))
            .unwrap();
        inbox
            .resolve(
                "ghost:s:9",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        let discard_replay = inbox
            .resolve(
                "ghost:s:9",
                StagingResolveAction::Discard,
                None,
                &mut store,
                &storage,
            )
            .unwrap();
        assert!(!discard_replay.merged, "同指纹丢弃重放必须幂等");
        let discarded_branch = inbox
            .resolve(
                "ghost:s:9",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect_err("已丢弃 ID 再提交必须分流提示");
        assert_eq!(
            discarded_branch,
            "proposal not found: ghost:s:9 [discarded]"
        );

        let unknown_branch = inbox
            .resolve(
                "ghost:s:404",
                StagingResolveAction::Commit,
                None,
                &mut store,
                &storage,
            )
            .expect_err("未知 ID 必须分流提示");
        assert_eq!(unknown_branch, "proposal not found: ghost:s:404 [unknown]");
        std::fs::remove_file(path).ok();
    }
}
