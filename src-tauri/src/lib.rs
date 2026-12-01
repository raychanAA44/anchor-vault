//! Anchor Vault Tauri 入口：加密热存储装载、内存热图谱构建、CH-02 IPC 注册。
//!
//! 启动策略：
//! 1. 从应用数据目录装载/生成每安装随机主密钥，派生四域子密钥；
//! 2. 打开 `MessagePack + Zstd + XChaCha20-Poly1305` 热存储；
//! 3. 若存在旧版明文 `dev_sandbox.json`，加密迁移成功后删除明文；
//! 4. 热图谱为空时注入开发态 Mock 视图（仅内存，不落明文）；
//! 5. 注册 V0.1 的 11 个命令 + CH-02 的 15 个契约命令。

mod commands;
mod commands_ch02;
mod core;
mod ipc;
mod runtime;

use std::sync::Mutex;

use tauri::Manager;

use crate::commands::VaultState;
use crate::core::graph::GraphStore;
use crate::core::models::VaultDocument;
use crate::core::staging::StagingInbox;
use crate::core::storage::{EncryptedHotStore, VaultKeys, VaultStorage};
use crate::runtime::VaultRuntime;

/// 开发态初始视图（仅当热存储为空时使用，不写入磁盘明文）。
const DEV_SEED: &str = include_str!("../../schemas/fixtures/mock_vault_v01.json");

fn bootstrap_document(storage: &impl VaultStorage) -> Result<VaultDocument, String> {
    let doc = storage.load()?;
    if !doc.nodes.is_empty() {
        return Ok(doc);
    }
    serde_json::from_str::<VaultDocument>(DEV_SEED)
        .map_err(|err| format!("开发态 Mock 夹具解析失败: {err}"))
}

fn startup_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
    Box::new(std::io::Error::other(message.into()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;

            let keys = VaultKeys::load_or_create_dev(&data_dir)
                .map_err(|err| startup_error(format!("金库密钥装载失败: {err}")))?;
            let hot_key = *keys.subkeys().hot();
            let storage = EncryptedHotStore::new(&data_dir, hot_key)
                .map_err(|err| startup_error(format!("热存储初始化失败: {err}")))?;

            let legacy_path = data_dir.join("dev_sandbox.json");
            match storage.migrate_legacy_json(&legacy_path) {
                Ok(true) => eprintln!(
                    "[anchor-vault] 已将旧版明文沙盒加密迁移为热存储并删除明文: {}",
                    legacy_path.display()
                ),
                Ok(false) => {}
                Err(err) => {
                    return Err(startup_error(format!("旧版明文沙盒迁移失败: {err}")));
                }
            }

            let document = bootstrap_document(&storage)
                .map_err(|err| startup_error(format!("热图谱装载失败: {err}")))?;

            app.manage(VaultRuntime::new(data_dir, keys));
            app.manage(VaultState {
                store: Mutex::new(GraphStore::from_doc(document)),
                inbox: Mutex::new(StagingInbox::new()),
                storage: Box::new(storage),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_get_matrix,
            commands::vault_get_node_detail,
            commands::vault_get_edge_detail,
            commands::vault_upsert_node,
            commands::vault_upsert_edge,
            commands::vault_delete_entity,
            commands::vault_search,
            commands::ingest_preview_table,
            commands::ingest_create_proposal,
            commands::staging_list,
            commands::staging_resolve,
            commands_ch02::vault_initialize_database,
            commands_ch02::vault_security_status,
            commands_ch02::vault_address_fingerprint,
            commands_ch02::vault_list_entities,
            commands_ch02::vault_get_entity,
            commands_ch02::vault_query_edges,
            commands_ch02::vault_list_mail_messages,
            commands_ch02::vault_list_ip_snapshots,
            commands_ch02::vault_list_usage_events,
            commands_ch02::vault_list_field_history,
            commands_ch02::vault_list_appeal_logs,
            commands_ch02::vault_list_registration_drafts,
            commands_ch02::vault_get_registration_draft,
            commands_ch02::vault_get_overview_snapshot,
            commands_ch02::vault_get_mail_hub_snapshot,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Anchor Vault");
}
