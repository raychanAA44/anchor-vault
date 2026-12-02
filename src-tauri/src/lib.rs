//! Anchor Vault Tauri 入口：SQLCipher 单真源运行时装载与 CH-02 IPC 注册。
//!
//! 启动策略（Phase 1A）：
//! 1. 从应用数据目录装载/生成每安装随机主密钥，派生四域子密钥；
//! 2. 打开 SQLCipher 并原子执行迁移，冷块存储独立初始化；
//! 3. **零假种子**：空数据目录首次启动实体数严格为 0，不注入任何 Mock 数据；
//! 4. 注册 CH-02 全部命令（P1A 批 2 暂存/风险/图谱入口已接入真实实现）。

mod commands_ch02;
mod core;
mod ipc;
mod runtime;

use tauri::Manager;

use crate::core::storage::VaultKeys;
use crate::runtime::VaultRuntime;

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

            let runtime = VaultRuntime::open_dev(&data_dir, keys)
                .map_err(|err| startup_error(format!("SQLCipher 单真源初始化失败: {err}")))?;

            app.manage(runtime);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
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
            commands_ch02::vault_upsert_entity,
            commands_ch02::vault_delete_entity,
            commands_ch02::vault_restore_entity,
            commands_ch02::vault_upsert_edge,
            commands_ch02::vault_delete_edge,
            commands_ch02::vault_rebind_edge,
            commands_ch02::vault_rollback_field,
            commands_ch02::vault_save_registration_draft,
            commands_ch02::vault_commit_registration,
            commands_ch02::vault_record_usage_event,
            commands_ch02::vault_seal_secret,
            commands_ch02::vault_reveal_secret,
            commands_ch02::vault_list_groups,
            commands_ch02::vault_upsert_group,
            commands_ch02::vault_list_staging_proposals,
            commands_ch02::vault_create_staging_proposal,
            commands_ch02::vault_resolve_staging_proposal,
            commands_ch02::vault_get_risk_propagation,
            commands_ch02::vault_preflight_score,
            commands_ch02::vault_get_graph_projection,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Anchor Vault");
}
