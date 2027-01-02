//! Wave R5-3 · Secretless AI 编码运行态护盾、第三方明文配置无损接管与零落盘 DLP 巡检。
//!
//! 产品红线：
//! 1. 100% 纯本地离线运行，零新增外部联网；
//! 2. 零明文二次污染：DLP 扫描仅留存路径、行号、形态类别、时间线索与不可逆短指纹，绝不落盘或返回明文；
//! 3. 接管第三方明文配置必须 100% 经过「待审变更」人工确认，且改写前必须保留可字节级还原的备份；
//! 4. 锁屏与公共防窥模式硬阻断由命令层统一兜底。

pub mod avignore;
pub mod dlp;
pub mod guard;
pub mod rules;
pub mod takeover;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::crypto::{self, PwdHmacKey};
use crate::core::storage::cold::ColdStore;
use crate::ipc::IpcError;

pub use dlp::{scan_transcript_and_shell_dlp, DlpScanReportDto};
#[allow(unused_imports)]
pub use dlp::DlpFindingDto;
#[allow(unused_imports)]
pub use avignore::AvIgnore;
#[allow(unused_imports)]
pub use guard::{
    detect_coding_tools, evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore,
    install_coding_shield, sync_agents_md_guidance, sync_agents_md_guidance_with_bridge,
    uninstall_coding_shield, AgentsMdSyncResultDto, CodingToolStatusDto, ShieldActionResultDto,
};
#[allow(unused_imports)]
pub use rules::total_rule_count;
#[allow(unused_imports)]
pub use guard::{record_guard_intercept_audit, CodingGuardDecision, CodingGuardRemediation};
pub use takeover::{
    apply_config_takeover_rewrite, rollback_config_takeover, scan_plaintext_configs,
    stage_config_takeover_proposals, ApplyTakeoverItem, ApplyTakeoverResultDto,
    PlaintextConfigFindingDto, RollbackTakeoverResultDto, StageConfigTakeoverResultDto,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingToolId {
    ClaudeCode,
    Cursor,
    Windsurf,
    #[serde(rename = "opencode")]
    OpenCode,
    Codex,
    Cline,
    VscodeCopilot,
    Goose,
    OpenClaw,
    Hermes,
}

impl CodingToolId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::OpenCode => "opencode",
            Self::Codex => "codex",
            Self::Cline => "cline",
            Self::VscodeCopilot => "vscode_copilot",
            Self::Goose => "goose",
            Self::OpenClaw => "open_claw",
            Self::Hermes => "hermes",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::OpenCode => "OpenCode",
            Self::Codex => "Codex CLI",
            Self::Cline => "Cline",
            Self::VscodeCopilot => "VS Code Copilot",
            Self::Goose => "Goose",
            Self::OpenClaw => "OpenClaw",
            Self::Hermes => "Hermes",
        }
    }

    pub fn all() -> [Self; 10] {
        [
            Self::ClaudeCode,
            Self::Cursor,
            Self::Windsurf,
            Self::OpenCode,
            Self::Codex,
            Self::Cline,
            Self::VscodeCopilot,
            Self::Goose,
            Self::OpenClaw,
            Self::Hermes,
        ]
    }

    pub fn protection_tier(self) -> ProtectionTier {
        match self {
            Self::ClaudeCode
            | Self::Cursor
            | Self::Codex
            | Self::Goose
            | Self::Windsurf
            | Self::VscodeCopilot => ProtectionTier::NativeRuntimeHook,
            Self::OpenCode | Self::Hermes => ProtectionTier::ConditionalRuntimeHook,
            Self::Cline | Self::OpenClaw => ProtectionTier::TakeoverAndGuidance,
        }
    }

    pub fn supports_native_hook(self) -> bool {
        matches!(self.protection_tier(), ProtectionTier::NativeRuntimeHook)
    }

    pub fn capabilities(self) -> Vec<String> {
        match self.protection_tier() {
            ProtectionTier::NativeRuntimeHook => {
                let has_post_hook = matches!(
                    self,
                    Self::ClaudeCode | Self::Cursor | Self::Codex | Self::Goose
                );
                let mut capabilities = vec!["native_pre_tool_hook".to_string()];
                if has_post_hook {
                    capabilities.push("native_post_tool_hook".to_string());
                }
                capabilities.push("config_takeover".to_string());
                capabilities.push("dlp_scan".to_string());
                capabilities
            }
            ProtectionTier::ConditionalRuntimeHook => vec![
                "conditional_runtime_hook_template".to_string(),
                "sha256_pin_required".to_string(),
                "config_takeover".to_string(),
                "dlp_scan".to_string(),
            ],
            ProtectionTier::TakeoverAndGuidance => vec![
                "config_takeover".to_string(),
                "agents_md_guidance".to_string(),
                "dlp_scan".to_string(),
            ],
        }
    }

    pub fn capability_summary(self) -> &'static str {
        match self {
            Self::ClaudeCode | Self::Cursor | Self::Codex | Self::Goose => {
                "原生运行态拦截钩子（文件读取硬阻断）+ 明文配置接管 + DLP 巡检；四项强保护须核验 Fail-Closed 键。"
            }
            Self::Windsurf => {
                "Windsurf Cascade 原生运行态 Hook（pre_read_code / pre_write_code / pre_run_command / pre_mcp_tool_use；阻断、畸形 JSON、内部异常均 exit 2）。兼容 Devin Local 的 PreToolUse deny JSON，但不代写 Devin 配置。"
            }
            Self::VscodeCopilot => {
                "VS Code Copilot 原生 preToolUse Hook（纯内存判定；阻断时 stdout 单行 permissionDecision=deny JSON + exit 2）。严防工作区 .vscode/settings.json 篡改 chat.tools.autoApprove / chat.useHooks。"
            }
            Self::Hermes => {
                "条件式外挂 Hook 模板（仅人工安装，须对脚本/桥做 SHA-256 钉选；注意 HERMES_SAFE_MODE=1 会跳过全部外挂与 Shell Hook）。子代理拥有独立权限，且 execute_code 与无互动 ask 逃逸路径仍须人工兜底；不冒充强隔离。"
            }
            Self::OpenCode => {
                "条件式 Shell Hook 模板（仅人工安装，须对脚本/桥做 SHA-256 钉选）。子代理拥有独立权限，且无互动 ask 逃逸路径仍须人工兜底；不冒充强隔离。"
            }
            Self::Cline => {
                "Windows 端文件式 Hook 不受支持；仅靠 Layer 2 mcp.json 密文接管 + av:// 净室 + Git pre-commit 防护与 AGENTS.md 引导。"
            }
            Self::OpenClaw => {
                "createHookRunner 默认 catchErrors:true，属 Fail-Open；仅靠 Layer 2 mcp.json 密文接管 + av:// 净室 + Git pre-commit 防护与 AGENTS.md 引导。"
            }
        }
    }
}

/// UX 握手口径：按真实工具能力诚实分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTier {
    NativeRuntimeHook,
    ConditionalRuntimeHook,
    TakeoverAndGuidance,
}

/// UX 握手口径四类防护状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolProtectionStatus {
    Protected,
    Unprotected,
    PlaintextFound,
    ConfigError,
}

/// 宿主机目录视图（生产态读取真实环境变量，测试态可注入临时目录）。
#[derive(Debug, Clone)]
pub struct CodingHostPaths {
    pub home_dir: PathBuf,
    pub appdata_dir: PathBuf,
    #[allow(dead_code)]
    pub local_appdata_dir: PathBuf,
}

impl CodingHostPaths {
    pub fn detect_from_env() -> Self {
        let home_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let appdata_dir = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join("AppData").join("Roaming"));
        let local_appdata_dir = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join("AppData").join("Local"));
        Self {
            home_dir,
            appdata_dir,
            local_appdata_dir,
        }
    }

    pub fn tool_config_dir(&self, tool: CodingToolId) -> PathBuf {
        match tool {
            CodingToolId::ClaudeCode => self.home_dir.join(".claude"),
            CodingToolId::Cursor => self.home_dir.join(".cursor"),
            CodingToolId::Windsurf => self.home_dir.join(".codeium").join("windsurf"),
            CodingToolId::OpenCode => self.home_dir.join(".config").join("opencode"),
            CodingToolId::Codex => self.home_dir.join(".codex"),
            CodingToolId::Cline => self
                .appdata_dir
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev"),
            CodingToolId::VscodeCopilot => self.appdata_dir.join("Code").join("User"),
            CodingToolId::Goose => self.home_dir.join(".config").join("goose"),
            CodingToolId::OpenClaw => self.home_dir.join(".openclaw"),
            CodingToolId::Hermes => self.home_dir.join(".hermes"),
        }
    }

    pub fn tool_hook_config_path(&self, tool: CodingToolId) -> PathBuf {
        match tool {
            CodingToolId::ClaudeCode => self.home_dir.join(".claude").join("settings.json"),
            CodingToolId::Cursor => self.home_dir.join(".cursor").join("hooks.json"),
            CodingToolId::Windsurf => self
                .home_dir
                .join(".codeium")
                .join("windsurf")
                .join("hooks.json"),
            CodingToolId::OpenCode => self
                .home_dir
                .join(".config")
                .join("opencode")
                .join("opencode.json"),
            CodingToolId::Codex => self.home_dir.join(".codex").join("hooks.json"),
            CodingToolId::Cline => self
                .appdata_dir
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
                .join("settings")
                .join("cline_mcp_settings.json"),
            CodingToolId::VscodeCopilot => self
                .home_dir
                .join(".copilot")
                .join("hooks")
                .join("anchor-vault.json"),
            CodingToolId::Goose => self
                .home_dir
                .join(".config")
                .join("goose")
                .join("hooks.json"),
            CodingToolId::OpenClaw => self.home_dir.join(".openclaw").join("hooks.json"),
            CodingToolId::Hermes => self.home_dir.join(".hermes").join("hooks.json"),
        }
    }

    pub fn tool_mcp_config_candidates(&self, tool: CodingToolId) -> Vec<PathBuf> {
        match tool {
            CodingToolId::ClaudeCode => vec![
                self.home_dir.join(".claude.json"),
                self.home_dir.join(".claude").join("settings.json"),
                self.appdata_dir
                    .join("Claude")
                    .join("claude_desktop_config.json"),
            ],
            CodingToolId::Cursor => vec![
                self.home_dir.join(".cursor").join("mcp.json"),
                self.appdata_dir
                    .join("Cursor")
                    .join("User")
                    .join("globalStorage")
                    .join("mcp.json"),
            ],
            CodingToolId::Windsurf => vec![
                self.home_dir
                    .join(".codeium")
                    .join("windsurf")
                    .join("mcp_config.json"),
            ],
            CodingToolId::OpenCode => vec![
                self.home_dir
                    .join(".config")
                    .join("opencode")
                    .join("opencode.json"),
                self.home_dir.join(".opencode").join("config.json"),
            ],
            CodingToolId::Codex => vec![
                self.home_dir.join(".codex").join("config.json"),
                self.home_dir.join(".codex").join("mcp.json"),
            ],
            CodingToolId::Cline => vec![self
                .appdata_dir
                .join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
                .join("settings")
                .join("cline_mcp_settings.json")],
            CodingToolId::VscodeCopilot => {
                vec![self.appdata_dir.join("Code").join("User").join("mcp.json")]
            }
            CodingToolId::Goose => vec![
                self.home_dir
                    .join(".config")
                    .join("goose")
                    .join("config.yaml"),
                self.home_dir
                    .join(".config")
                    .join("goose")
                    .join("mcp.json"),
                self.home_dir
                    .join(".config")
                    .join("goose")
                    .join("profiles.json"),
            ],
            CodingToolId::OpenClaw => vec![
                self.home_dir.join(".openclaw").join("openclaw.json"),
                self.home_dir.join(".openclaw").join("mcp.json"),
                self.home_dir.join(".openclaw").join("config.json"),
            ],
            CodingToolId::Hermes => vec![
                self.home_dir.join(".hermes").join("config.json"),
                self.home_dir.join(".hermes").join("mcp.json"),
                self.home_dir.join(".hermes").join("settings.json"),
            ],
        }
    }

    pub fn dlp_history_roots(&self) -> Vec<(&'static str, PathBuf)> {
        vec![
            (
                "claude_transcript",
                self.home_dir.join(".claude").join("projects"),
            ),
            ("cursor_transcript", self.home_dir.join(".cursor")),
            (
                "windsurf_transcript",
                self.home_dir.join(".codeium").join("windsurf"),
            ),
            (
                "opencode_transcript",
                self.home_dir.join(".local").join("share").join("opencode"),
            ),
            (
                "codex_transcript",
                self.home_dir.join(".codex").join("sessions"),
            ),
            (
                "codex_transcript",
                self.home_dir.join(".codex").join("history.jsonl"),
            ),
            (
                "goose_transcript",
                self.home_dir.join(".config").join("goose").join("sessions"),
            ),
            (
                "goose_transcript",
                self.home_dir
                    .join(".local")
                    .join("share")
                    .join("goose")
                    .join("sessions"),
            ),
            (
                "openclaw_transcript",
                self.home_dir.join(".openclaw").join("sessions"),
            ),
            (
                "openclaw_transcript",
                self.home_dir.join(".openclaw").join("logs"),
            ),
            (
                "hermes_transcript",
                self.home_dir.join(".hermes").join("sessions"),
            ),
            ("hermes_transcript", self.home_dir.join(".hermes").join("logs")),
            (
                "powershell_history",
                self.appdata_dir
                    .join("Microsoft")
                    .join("Windows")
                    .join("PowerShell")
                    .join("PSReadLine")
                    .join("ConsoleHost_history.txt"),
            ),
            ("shell_history", self.home_dir.join(".bash_history")),
            ("shell_history", self.home_dir.join(".zsh_history")),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EncryptedBackupMeta {
    pub original_path: String,
    pub existed: bool,
    pub original_sha256: Option<String>,
    pub cold_blob_id: Option<String>,
    pub created_at_ms: i64,
}

pub(crate) fn backup_meta_key(backup_key: &str) -> String {
    format!("coding_shield_backup:{backup_key}")
}

pub(crate) fn has_encrypted_backup(conn: &Connection, backup_key: &str) -> bool {
    let key = backup_meta_key(backup_key);
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM _meta WHERE key = ?1);",
        params![key],
        |row| row.get::<_, bool>(0),
    )
    .unwrap_or(false)
}

/// 将外部配置文件原字节加密写入 ColdStore，并将元信息（仅含冷块 ID 与 SHA-256，零明文）存入 SQLCipher `_meta`。
pub(crate) fn store_encrypted_backup(
    conn: &Connection,
    cold: &ColdStore,
    backup_key: &str,
    original_path: &str,
    existed: bool,
    raw_bytes: Option<&[u8]>,
    now_ms: i64,
) -> Result<String, IpcError> {
    let meta_key = backup_meta_key(backup_key);
    if has_encrypted_backup(conn, backup_key) {
        return Ok(format!("vault://_meta/{meta_key}"));
    }

    let (original_sha256, cold_blob_id) = if existed {
        let bytes = raw_bytes.ok_or_else(|| IpcError::storage("加密备份缺少原始配置字节"))?;
        let sha = crypto::sha256_hex(bytes);
        let blob = cold
            .put(bytes, Some("application/octet-stream"))
            .map_err(IpcError::storage)?;
        (Some(sha), Some(blob.blob_id))
    } else {
        (None, None)
    };

    let meta = EncryptedBackupMeta {
        original_path: original_path.to_string(),
        existed,
        original_sha256,
        cold_blob_id,
        created_at_ms: now_ms,
    };
    let meta_json = serde_json::to_string(&meta)
        .map_err(|e| IpcError::storage(format!("序列化加密备份元信息失败: {e}")))?;
    conn.execute(
        "INSERT OR REPLACE INTO _meta (key, value) VALUES (?1, ?2);",
        params![meta_key, meta_json],
    )
    .map_err(|e| IpcError::storage(format!("写入加密备份元信息失败: {e}")))?;

    Ok(format!("vault://_meta/{meta_key}"))
}

pub(crate) fn load_and_delete_encrypted_backup(
    conn: &Connection,
    cold: &ColdStore,
    backup_key: &str,
) -> Result<(EncryptedBackupMeta, Option<Zeroizing<Vec<u8>>>), IpcError> {
    let meta_key = backup_meta_key(backup_key);
    let raw_meta: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![meta_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取加密备份元信息失败: {e}")))?;
    let raw_meta = raw_meta.ok_or_else(|| IpcError::not_found("未找到该配置的加密备份记录"))?;
    let meta: EncryptedBackupMeta = serde_json::from_str(&raw_meta)
        .map_err(|e| IpcError::storage(format!("解析加密备份元信息失败: {e}")))?;

    let bytes = if meta.existed {
        let blob_id = meta
            .cold_blob_id
            .as_deref()
            .ok_or_else(|| IpcError::storage("加密备份元信息缺少 cold_blob_id"))?;
        let decrypted = Zeroizing::new(cold.get(blob_id).map_err(IpcError::storage)?);
        if let Some(expected_sha) = meta.original_sha256.as_deref() {
            if crypto::sha256_hex(&decrypted) != expected_sha {
                return Err(IpcError::validation_failed("加密备份 SHA-256 完整性校验失败"));
            }
        }
        Some(decrypted)
    } else {
        None
    };

    Ok((meta, bytes))
}

pub(crate) fn finalize_delete_encrypted_backup(
    conn: &Connection,
    cold: &ColdStore,
    backup_key: &str,
    cold_blob_id: Option<&str>,
) {
    let meta_key = backup_meta_key(backup_key);
    let _ = conn.execute("DELETE FROM _meta WHERE key = ?1;", params![meta_key]);
    if let Some(blob_id) = cold_blob_id {
        let _ = cold.delete_blob(blob_id);
    }
}

/// 使用主口令派生的 `PwdHmacKey` 计算不可逆短指纹（16 hex chars，零明文）。
pub(crate) fn short_secret_fingerprint(pwd_hmac: &PwdHmacKey, secret: &str) -> String {
    use hkdf::hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac =
        HmacSha256::new_from_slice(pwd_hmac.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"AV_R5_3_DLP_FP_V1|");
    mac.update(secret.as_bytes());
    let bytes = mac.finalize().into_bytes();
    hex_encode(&bytes[..8])
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
