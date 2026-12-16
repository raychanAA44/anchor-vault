//! Wave R5-3 · Secretless AI 编码运行态护盾、第三方明文配置接管与零落盘 DLP 巡检命令层。

use std::path::PathBuf;

use super::v6::assert_sensitive_action_allowed;
use super::*;
use crate::core::coding_shield::{
    self, AgentsMdSyncResultDto, ApplyTakeoverItem, ApplyTakeoverResultDto, CodingHostPaths,
    CodingToolId, CodingToolStatusDto, DlpScanReportDto, PlaintextConfigFindingDto,
    RollbackTakeoverResultDto, ShieldActionResultDto, StageConfigTakeoverResultDto,
};
use crate::core::storage::envelope;

fn require_unlocked_and_unmasked(state: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked(format!(
            "金库已锁定，禁止执行 {action}"
        )));
    }
    assert_sensitive_action_allowed(state, action)
}

fn resolve_guard_bridge_bin() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "anchor-mcp-bridge.exe"
    } else {
        "anchor-mcp-bridge"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(bin_name);
            if candidate.exists() {
                return candidate;
            }
            return candidate;
        }
    }
    PathBuf::from(bin_name)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_detect(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<CodingToolStatusDto>, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_detect")?;
    let paths = CodingHostPaths::detect_from_env();
    state.with_session(|session| {
        Ok(coding_shield::detect_coding_tools(
            session.db.conn(),
            &paths,
            true,
        ))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_install(
    state: State<'_, VaultRuntime>,
    tool_id: CodingToolId,
) -> Result<ShieldActionResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_install")?;
    let paths = CodingHostPaths::detect_from_env();
    let guard_bin = resolve_guard_bridge_bin();
    state.with_session(|session| {
        coding_shield::install_coding_shield(
            session.db.conn(),
            &session.cold,
            tool_id,
            &guard_bin,
            &paths,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_uninstall(
    state: State<'_, VaultRuntime>,
    tool_id: CodingToolId,
) -> Result<ShieldActionResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_uninstall")?;
    let paths = CodingHostPaths::detect_from_env();
    state.with_session(|session| {
        coding_shield::uninstall_coding_shield(
            session.db.conn(),
            &session.cold,
            tool_id,
            &paths,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_scan_configs(
    state: State<'_, VaultRuntime>,
    extra_paths: Option<Vec<String>>,
) -> Result<Vec<PlaintextConfigFindingDto>, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_scan_configs")?;
    let paths = CodingHostPaths::detect_from_env();
    let extras: Vec<PathBuf> = extra_paths
        .unwrap_or_default()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    state.with_session(|session| {
        Ok(coding_shield::scan_plaintext_configs(
            &session.pwd_hmac,
            &paths,
            &extras,
        ))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_stage_takeover(
    state: State<'_, VaultRuntime>,
    finding_ids: Option<Vec<String>>,
    extra_paths: Option<Vec<String>>,
) -> Result<StageConfigTakeoverResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_stage_takeover")?;
    let paths = CodingHostPaths::detect_from_env();
    let extras: Vec<PathBuf> = extra_paths
        .unwrap_or_default()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let ids = finding_ids.unwrap_or_default();
    state.with_session(|session| {
        coding_shield::stage_config_takeover_proposals(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
            &paths,
            &extras,
            &ids,
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_apply_takeover(
    state: State<'_, VaultRuntime>,
    items: Vec<ApplyTakeoverItem>,
) -> Result<ApplyTakeoverResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_apply_takeover")?;
    let bridge_bin = resolve_guard_bridge_bin();
    state.with_session(|session| {
        coding_shield::apply_config_takeover_rewrite(
            session.db.conn(),
            &session.cold,
            &bridge_bin,
            &items,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_rollback_takeover(
    state: State<'_, VaultRuntime>,
    config_path: String,
) -> Result<RollbackTakeoverResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_rollback_takeover")?;
    state.with_session(|session| {
        coding_shield::rollback_config_takeover(
            session.db.conn(),
            &session.cold,
            &config_path,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_scan_dlp(
    state: State<'_, VaultRuntime>,
    extra_paths: Option<Vec<String>>,
) -> Result<DlpScanReportDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_scan_dlp")?;
    let paths = CodingHostPaths::detect_from_env();
    let extras: Vec<PathBuf> = extra_paths
        .unwrap_or_default()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    state.with_session(|session| {
        coding_shield::scan_transcript_and_shell_dlp(
            session.db.conn(),
            &session.cold,
            &session.pwd_hmac,
            &paths,
            &extras,
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_coding_shield_sync_agents_md(
    state: State<'_, VaultRuntime>,
    project_dir: Option<String>,
    write_to_disk: Option<bool>,
) -> Result<AgentsMdSyncResultDto, IpcError> {
    require_unlocked_and_unmasked(state.inner(), "coding_shield_sync_agents_md")?;
    let paths = CodingHostPaths::detect_from_env();
    let project_path = project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    state.with_session(|session| {
        coding_shield::sync_agents_md_guidance(
            session.db.conn(),
            &paths,
            project_path.as_deref(),
            write_to_disk.unwrap_or(true),
        )
    })
}
