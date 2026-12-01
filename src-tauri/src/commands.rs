//! V0.1 冻结的 11 个 Tauri Commands（7 个热图谱 + 4 个导入/暂存）。
//!
//! 参数名与 `src/lib/types.ts` 中 `V01Commands` 完全一致（snake_case），
//! 因此每个 command 使用 `rename_all = "snake_case"` 覆盖 Tauri 默认 camelCase。

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use tauri::State;

use crate::core::graph::GraphStore;
use crate::core::ingest;
use crate::core::models::{
    CreateProposalArgs, DeleteEntityKind, DeleteEntityResult, EdgeDetail, ItemSelection,
    MatrixProjection, MutationProposal, NodeDetail, NodeType, SearchHit, StagingResolveAction,
    StagingResolveResult, TablePreview, VaultEdge, VaultNode,
};
use crate::core::staging::StagingInbox;
use crate::core::storage::VaultStorage;

pub struct VaultState {
    pub store: Mutex<GraphStore>,
    pub inbox: Mutex<StagingInbox>,
    pub storage: Box<dyn VaultStorage>,
}

const LOCK_ERROR: &str = "vault graph store lock poisoned";

fn lock_store<'a>(
    state: &'a State<'_, VaultState>,
) -> Result<std::sync::MutexGuard<'a, GraphStore>, String> {
    state.store.lock().map_err(|_| LOCK_ERROR.to_string())
}

/// 读路径：加锁后在内存图上执行只读查询。
fn read_store<T>(
    state: &State<'_, VaultState>,
    query: impl FnOnce(&GraphStore) -> T,
) -> Result<T, String> {
    let store = lock_store(state)?;
    Ok(query(&store))
}

/// 写路径：变更成功后原子落盘；落盘失败则回滚内存快照，避免内存与磁盘分叉。
fn mutate_and_persist<T>(
    state: &State<'_, VaultState>,
    mutate: impl FnOnce(&mut GraphStore) -> Result<T, String>,
) -> Result<T, String> {
    let mut store = lock_store(state)?;
    persist_mutation(&mut store, state.storage.as_ref(), mutate)
}

/// 内存变更 + 落盘；写盘失败按快照回滚，主库与磁盘保持同一旧版本。
fn persist_mutation<T>(
    store: &mut GraphStore,
    storage: &dyn VaultStorage,
    mutate: impl FnOnce(&mut GraphStore) -> Result<T, String>,
) -> Result<T, String> {
    let snapshot = store.to_doc();
    let value = mutate(&mut *store)?;
    if let Err(err) = storage.save(&store.to_doc()) {
        *store = GraphStore::from_doc(snapshot);
        return Err(err);
    }
    Ok(value)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_matrix(
    state: State<'_, VaultState>,
    pivot_type: NodeType,
    include_out: bool,
) -> Result<MatrixProjection, String> {
    read_store(&state, |store| store.get_matrix(pivot_type, include_out))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_node_detail(
    state: State<'_, VaultState>,
    node_id: String,
) -> Result<NodeDetail, String> {
    read_store(&state, |store| store.get_node_detail(&node_id))?
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_edge_detail(
    state: State<'_, VaultState>,
    edge_id: String,
) -> Result<EdgeDetail, String> {
    read_store(&state, |store| store.get_edge_detail(&edge_id))?
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_node(
    state: State<'_, VaultState>,
    node: VaultNode,
) -> Result<VaultNode, String> {
    mutate_and_persist(&state, |store| store.upsert_node(node))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_edge(
    state: State<'_, VaultState>,
    edge: VaultEdge,
    merge_existing: Option<bool>,
) -> Result<VaultEdge, String> {
    mutate_and_persist(&state, |store| match merge_existing {
        Some(true) => merge_edge_by_pair(store, edge),
        // 省略 / `null` / `false` 逐字节保持旧整条 upsert 语义。
        _ => store.upsert_edge(edge),
    })
}

/// `merge_existing = true`：Email 锚点按 `(source_hub_id, platform_id)` 先查后并。
///
/// 已有唯一边时保留其 `id/status/account_meta/incidents/runtime_secrets/session_binding`，
/// 仅去重追加 `linked_asset_ids`；无匹配边时由后端铸确定性 ID，禁止前端自造边 ID。
fn merge_edge_by_pair(store: &mut GraphStore, edge: VaultEdge) -> Result<VaultEdge, String> {
    let hub = store
        .get_node_detail(&edge.source_hub_id)
        .map_err(|_| format!("source_hub_not_email:{}", edge.source_hub_id))?;
    if hub.node.node_type != NodeType::Email {
        return Err(format!("source_hub_not_email:{}", edge.source_hub_id));
    }
    let platform = store
        .get_node_detail(&edge.platform_id)
        .map_err(|_| format!("platform_not_platform:{}", edge.platform_id))?;
    if platform.node.node_type != NodeType::Platform {
        return Err(format!("platform_not_platform:{}", edge.platform_id));
    }

    match store.find_edge_by_pair(&edge.source_hub_id, &edge.platform_id)? {
        Some(existing) => {
            let mut merged = existing;
            for asset_id in edge.linked_asset_ids {
                if !merged.linked_asset_ids.contains(&asset_id) {
                    merged.linked_asset_ids.push(asset_id);
                }
            }
            store.upsert_edge(merged.clone())?;
            Ok(merged)
        }
        None => {
            let edge_id = ingest::unique_edge_id(&edge.source_hub_id, &edge.platform_id);
            if store.contains_edge(&edge_id) {
                return Err(format!("edge_id_collision:{edge_id}"));
            }
            let mut fresh = edge;
            fresh.id = edge_id;
            let mut seen = HashSet::new();
            fresh
                .linked_asset_ids
                .retain(|asset_id| seen.insert(asset_id.clone()));
            store.upsert_edge(fresh)
        }
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_entity(
    state: State<'_, VaultState>,
    kind: DeleteEntityKind,
    id: String,
) -> Result<DeleteEntityResult, String> {
    mutate_and_persist(&state, |store| store.delete_entity(kind, &id))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_search(
    state: State<'_, VaultState>,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<SearchHit>, String> {
    read_store(&state, |store| store.search(&query, limit))
}

// --- WO-003 离线导入与暂存箱 ---

/// 只读预览：解析表头、样例行与列类型推荐，绝不改动主库。
#[tauri::command(rename_all = "snake_case")]
pub fn ingest_preview_table(file_path: String) -> Result<TablePreview, String> {
    ingest::preview_table(Path::new(&file_path))
}

/// 生成提案并入暂存箱；此处不写主库、不落盘。
#[tauri::command(rename_all = "snake_case")]
pub fn ingest_create_proposal(
    state: State<'_, VaultState>,
    args: CreateProposalArgs,
    draft_id: Option<String>,
) -> Result<MutationProposal, String> {
    if let Some(id) = &draft_id {
        validate_draft_id(id)?;
    }
    let mut proposal = {
        let store = lock_store(&state)?;
        match args {
            CreateProposalArgs::Table { file_path, mapping } => {
                ingest::build_table_proposal(Path::new(&file_path), &mapping, &store)?
            }
            CreateProposalArgs::Paste { raw_text } => {
                ingest::build_paste_proposal(&raw_text, &store)?
            }
        }
    };
    if let Some(id) = draft_id {
        proposal.id = id;
    }
    let mut inbox = state.inbox.lock().map_err(|_| LOCK_ERROR.to_string())?;
    inbox.push(proposal.clone())?;
    Ok(proposal)
}

/// `^ghost:[A-Za-z0-9_-]{1,24}:[0-9]{1,6}$` 且总长 `<= 40`（手写校验，不引正则 crate）。
fn validate_draft_id(id: &str) -> Result<(), String> {
    let valid = id.len() <= 40
        && id
            .strip_prefix("ghost:")
            .and_then(|rest| rest.rsplit_once(':'))
            .is_some_and(|(session, seq)| {
                !session.is_empty()
                    && session.len() <= 24
                    && session
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
                    && !seq.is_empty()
                    && seq.len() <= 6
                    && seq.bytes().all(|byte| byte.is_ascii_digit())
            });
    if valid {
        Ok(())
    } else {
        Err(format!("draft_id_invalid:{id}"))
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn staging_list(state: State<'_, VaultState>) -> Result<Vec<MutationProposal>, String> {
    let inbox = state.inbox.lock().map_err(|_| LOCK_ERROR.to_string())?;
    Ok(inbox.list())
}

/// 人类裁决：`commit` 才合并并落盘，`discard` 只出箱。
#[tauri::command(rename_all = "snake_case")]
pub fn staging_resolve(
    state: State<'_, VaultState>,
    proposal_id: String,
    action: StagingResolveAction,
    selection: Option<ItemSelection>,
) -> Result<StagingResolveResult, String> {
    // 锁序固定为 store → inbox，避免与其它命令交叉死锁。
    let mut store = lock_store(&state)?;
    let mut inbox = state.inbox.lock().map_err(|_| LOCK_ERROR.to_string())?;
    inbox.resolve(
        &proposal_id,
        action,
        selection,
        &mut store,
        state.storage.as_ref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{AccountMeta, AccountStatus, VaultDocument};
    use crate::core::storage::PlainSandboxStorage;
    use std::collections::HashMap;

    #[derive(serde::Deserialize)]
    struct ResolveIpcArgs {
        proposal_id: String,
        action: StagingResolveAction,
        #[serde(default)]
        selection: Option<ItemSelection>,
    }

    #[derive(serde::Deserialize)]
    struct UpsertEdgeIpcArgs {
        edge: VaultEdge,
        #[serde(default)]
        merge_existing: Option<bool>,
    }

    struct FailingStorage;

    impl VaultStorage for FailingStorage {
        fn load(&self) -> Result<VaultDocument, String> {
            Ok(PlainSandboxStorage::empty_document())
        }

        fn save(&self, _doc: &VaultDocument) -> Result<(), String> {
            Err("simulated save failure".to_string())
        }
    }

    fn email_node(id: &str, label: &str) -> VaultNode {
        VaultNode {
            id: id.to_string(),
            node_type: NodeType::Email,
            label: label.to_string(),
            alias_l0: "e***".to_string(),
            status: AccountStatus::Active,
            isolation_group: None,
            region_tag: None,
            attrs: HashMap::new(),
            cold_ref: None,
        }
    }

    fn platform_node(id: &str) -> VaultNode {
        VaultNode {
            id: id.to_string(),
            node_type: NodeType::Platform,
            label: id.to_string(),
            alias_l0: id.to_string(),
            status: AccountStatus::Active,
            isolation_group: None,
            region_tag: None,
            attrs: HashMap::new(),
            cold_ref: None,
        }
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

    fn store_with(nodes: Vec<VaultNode>, edges: Vec<VaultEdge>) -> GraphStore {
        let mut doc = PlainSandboxStorage::empty_document();
        doc.nodes = nodes;
        doc.edges = edges;
        GraphStore::from_doc(doc)
    }

    #[test]
    fn t0_optional_selection_and_merge_existing_deserialize_to_none() {
        let omitted: ResolveIpcArgs =
            serde_json::from_str(r#"{"proposal_id":"ghost:s:1","action":"commit"}"#).unwrap();
        let explicit_null: ResolveIpcArgs = serde_json::from_str(
            r#"{"proposal_id":"ghost:s:1","action":"commit","selection":null}"#,
        )
        .unwrap();
        assert_eq!(omitted.selection, None);
        assert_eq!(explicit_null.selection, None);
        assert_eq!(omitted.proposal_id, explicit_null.proposal_id);
        assert_eq!(omitted.action, StagingResolveAction::Commit);

        let edge_json =
            serde_json::to_value(edge_fixture("edge_a_ms", "node_email_a", "node_plat_ms"))
                .unwrap();
        let omitted: UpsertEdgeIpcArgs =
            serde_json::from_value(serde_json::json!({ "edge": edge_json })).unwrap();
        let explicit_null: UpsertEdgeIpcArgs = serde_json::from_value(
            serde_json::json!({ "edge": edge_json, "merge_existing": null }),
        )
        .unwrap();
        let enabled: UpsertEdgeIpcArgs = serde_json::from_value(
            serde_json::json!({ "edge": edge_json, "merge_existing": true }),
        )
        .unwrap();
        let disabled: UpsertEdgeIpcArgs = serde_json::from_value(
            serde_json::json!({ "edge": edge_json, "merge_existing": false }),
        )
        .unwrap();
        assert_eq!(omitted.merge_existing, None);
        assert_eq!(explicit_null.merge_existing, None);
        assert_eq!(enabled.merge_existing, Some(true));
        assert_eq!(disabled.merge_existing, Some(false));
        assert_eq!(enabled.edge.id, "edge_a_ms");
    }

    #[test]
    fn t4_draft_id_validation_matches_ghost_pattern() {
        assert!(validate_draft_id("ghost:abc_1-x:42").is_ok());
        assert!(validate_draft_id("ghost:a:1").is_ok());
        assert!(validate_draft_id("ghost:aaaaaaaaaaaaaaaaaaaaaaaa:123456").is_ok());
        for invalid in [
            "",
            "ghost",
            "ghost:",
            "ghost::1",
            "ghost:abc",
            "ghost:abc:",
            "ghost:abc:1x",
            "ghost:abc:1234567",
            "ghost:has:colon:1",
            "ghost:abcdefghijklmnopqrstuvwxy:1",
            "ghost:ab c:1",
            "proposal_1",
        ] {
            assert_eq!(
                validate_draft_id(invalid),
                Err(format!("draft_id_invalid:{invalid}")),
                "非法 draft_id 必须拒绝：{invalid}"
            );
        }
    }

    #[test]
    fn t3_merge_existing_rolls_back_on_storage_failure() {
        let mut store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                platform_node("node_plat_ms"),
            ],
            Vec::new(),
        );
        let baseline = serde_json::to_vec(&store.to_doc()).unwrap();
        let mut incoming = edge_fixture("edge_user_supplied", "node_email_a", "node_plat_ms");
        incoming.linked_asset_ids = vec!["node_card_1".to_string()];

        let err = persist_mutation(&mut store, &FailingStorage, |store| {
            merge_edge_by_pair(store, incoming)
        })
        .expect_err("merge_existing 落盘失败必须回滚");
        assert!(err.contains("simulated save failure"));
        assert_eq!(serde_json::to_vec(&store.to_doc()).unwrap(), baseline);
        assert_eq!(store.edge_count(), 0, "失败后不得留下半成品边");
    }

    #[test]
    fn merge_existing_appends_assets_and_keeps_existing_fields() {
        let mut existing = edge_fixture("edge_existing", "node_email_a", "node_plat_ms");
        existing.linked_asset_ids = vec!["node_card_1".to_string()];
        existing.status = AccountStatus::Out;
        existing.account_meta.username = Some("keep".to_string());
        let mut store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                platform_node("node_plat_ms"),
            ],
            vec![existing],
        );
        let mut incoming = edge_fixture("edge_user_supplied", "node_email_a", "node_plat_ms");
        incoming.linked_asset_ids = vec!["node_card_1".to_string(), "node_card_2".to_string()];
        incoming.status = AccountStatus::Active;
        incoming.account_meta.username = Some("overwrite-attempt".to_string());

        let merged = merge_edge_by_pair(&mut store, incoming).unwrap();
        assert_eq!(merged.id, "edge_existing");
        assert_eq!(merged.status, AccountStatus::Out, "已有状态不得被覆盖");
        assert_eq!(
            merged.account_meta.username.as_deref(),
            Some("keep"),
            "已有 account_meta 不得被覆盖"
        );
        assert_eq!(
            merged.linked_asset_ids,
            vec!["node_card_1".to_string(), "node_card_2".to_string()]
        );
        assert_eq!(store.edge_count(), 1);
    }

    #[test]
    fn merge_existing_rejects_duplicate_pair_and_wrong_node_types() {
        let duplicate_store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                platform_node("node_plat_ms"),
            ],
            vec![
                edge_fixture("edge_a_ms", "node_email_a", "node_plat_ms"),
                edge_fixture("edge_a_ms_2", "node_email_a", "node_plat_ms"),
            ],
        );
        let mut duplicate_store = duplicate_store;
        let err = merge_edge_by_pair(
            &mut duplicate_store,
            edge_fixture("edge_new", "node_email_a", "node_plat_ms"),
        )
        .expect_err("同 pair 多条边必须拒绝猜测");
        assert_eq!(err, "pair_edge_duplicate:node_email_a:node_plat_ms:2");

        let mut wrong_hub = store_with(
            vec![
                platform_node("node_plat_ms"),
                platform_node("node_plat_other"),
            ],
            Vec::new(),
        );
        let err = merge_edge_by_pair(
            &mut wrong_hub,
            edge_fixture("edge_x", "node_plat_ms", "node_plat_other"),
        )
        .expect_err("source_hub 必须是 Email");
        assert_eq!(err, "source_hub_not_email:node_plat_ms");

        let mut wrong_platform = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                email_node("node_email_b", "b@example.com"),
            ],
            Vec::new(),
        );
        let err = merge_edge_by_pair(
            &mut wrong_platform,
            edge_fixture("edge_y", "node_email_a", "node_email_b"),
        )
        .expect_err("platform 必须是 Platform");
        assert_eq!(err, "platform_not_platform:node_email_b");
    }

    #[test]
    fn merge_existing_mints_id_and_rejects_collision() {
        let mut store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                platform_node("node_plat_ms"),
            ],
            Vec::new(),
        );
        let minted = merge_edge_by_pair(
            &mut store,
            edge_fixture("edge_frontend_supplied", "node_email_a", "node_plat_ms"),
        )
        .unwrap();
        assert_eq!(
            minted.id,
            ingest::unique_edge_id("node_email_a", "node_plat_ms")
        );
        assert_eq!(store.edge_count(), 1);

        let mut collision_store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                email_node("node_email_b", "b@example.com"),
                platform_node("node_plat_ms"),
                platform_node("node_plat_other"),
            ],
            vec![edge_fixture(
                "edge_email_a_plat_ms",
                "node_email_b",
                "node_plat_other",
            )],
        );
        let err = merge_edge_by_pair(
            &mut collision_store,
            edge_fixture("edge_frontend_supplied", "node_email_a", "node_plat_ms"),
        )
        .expect_err("确定性 ID 被其他 pair 占用必须报错");
        assert_eq!(err, "edge_id_collision:edge_email_a_plat_ms");

        let mut dangling_collision_store = store_with(
            vec![
                email_node("node_email_a", "a@example.com"),
                platform_node("node_plat_ms"),
            ],
            vec![edge_fixture(
                "edge_email_a_plat_ms",
                "node_email_missing",
                "node_plat_ms",
            )],
        );
        let err = merge_edge_by_pair(
            &mut dangling_collision_store,
            edge_fixture("edge_frontend_supplied", "node_email_a", "node_plat_ms"),
        )
        .expect_err("dangling 旧边占用 ID 同样必须报碰撞");
        assert_eq!(err, "edge_id_collision:edge_email_a_plat_ms");
    }
}
