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

fn resolve_guard_bridge_bin() -> Result<PathBuf, IpcError> {
    let exe = std::env::current_exe().map_err(|e| {
        IpcError::storage(format!(
            "无法定位当前可执行文件目录，未能校验 anchor-mcp-bridge 侧车组件: {e}"
        ))
    })?;
    let dir = exe.parent().ok_or_else(|| {
        IpcError::storage("当前可执行文件缺少父目录，未能校验 anchor-mcp-bridge 侧车组件")
    })?;
    resolve_guard_bridge_bin_in_dir(dir)
}

/// P1-4 · 在指定目录内解析并校验 `anchor-mcp-bridge` 侧车（同目录、非重解析点、Windows DACL 白名单）。
/// 缺失或 DACL 异常一律 fail-closed 返回明确中文错误，绝不静默落盘无效路径。
pub(crate) fn resolve_guard_bridge_bin_in_dir(dir: &std::path::Path) -> Result<PathBuf, IpcError> {
    let resolved = crate::mail::bridge::resolve_named_sidecar_in_dir(dir, "anchor-mcp-bridge")
        .map_err(|err| {
            let detail = err.detail.clone();
            IpcError {
                code: err.code,
                message: format!(
                    "未找到可用的 anchor-mcp-bridge 侧车组件，已拒绝写入无效路径（请确认与主程序同目录且未被安全软件隔离）：{}",
                    err.message
                ),
                detail,
            }
        })?;
    Ok(normalize_guard_bridge_path(&resolved))
}

fn normalize_guard_bridge_path(resolved: &std::path::Path) -> PathBuf {
    PathBuf::from(crate::mail::bridge::strip_windows_verbatim_prefix(
        &resolved.to_string_lossy(),
    ))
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
    let guard_bin = resolve_guard_bridge_bin()?;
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
    let bridge_bin = resolve_guard_bridge_bin()?;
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
    let bridge_bin = resolve_guard_bridge_bin()?;
    let project_path = project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    state.with_session(|session| {
        coding_shield::sync_agents_md_guidance_with_bridge(
            session.db.conn(),
            &paths,
            project_path.as_deref(),
            write_to_disk.unwrap_or(true),
            Some(&bridge_bin),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "av-p14-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn resolve_guard_bridge_bin_in_dir_missing_returns_fail_closed_err() {
        let dir = temp_test_dir("missing");
        let err = resolve_guard_bridge_bin_in_dir(&dir).expect_err("missing sidecar must fail");
        assert!(err.message.contains("anchor-mcp-bridge"), "message={}", err.message);
        assert!(err.message.contains("拒绝"), "message={}", err.message);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalized_guard_bridge_path_strips_verbatim_and_stays_absolute() {
        let dir = temp_test_dir("present");
        let bin_name = if cfg!(windows) {
            "anchor-mcp-bridge.exe"
        } else {
            "anchor-mcp-bridge"
        };
        let fake = dir.join(bin_name);
        fs::write(&fake, b"fake sidecar").expect("write fake sidecar");
        let canonical = fake.canonicalize().expect("canonicalize fake sidecar");
        let resolved = normalize_guard_bridge_path(&canonical);
        assert!(resolved.is_absolute());
        let resolved_str = resolved.to_string_lossy().to_string();
        assert!(
            !resolved_str.starts_with(r"\\?\"),
            "verbatim prefix leaked: {resolved_str}"
        );
        let expected = crate::mail::bridge::strip_windows_verbatim_prefix(
            &canonical.to_string_lossy(),
        );
        assert_eq!(resolved_str, expected);
        assert!(resolved_str.ends_with(bin_name));
        let _ = fs::remove_dir_all(&dir);
    }
}
