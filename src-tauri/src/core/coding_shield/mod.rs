//! Wave R5-3 · Secretless AI 编码运行态护盾、第三方明文配置无损接管与零落盘 DLP 巡检。
//!
//! 产品红线：
//! 1. 100% 纯本地离线运行，零新增外部联网；
//! 2. 零明文二次污染：DLP 扫描仅留存路径、行号、形态类别、时间线索与不可逆短指纹，绝不落盘或返回明文；
//! 3. 接管第三方明文配置必须 100% 经过「待审变更」人工确认，且改写前必须保留可字节级还原的备份；
//! 4. 锁屏与公共防窥模式硬阻断由命令层统一兜底。

pub mod dlp;
pub mod guard;
pub mod takeover;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::crypto::PwdHmacKey;

pub use dlp::{scan_transcript_and_shell_dlp, DlpScanReportDto};
#[allow(unused_imports)]
pub use dlp::DlpFindingDto;
pub use guard::{
    detect_coding_tools, evaluate_coding_guard_event, install_coding_shield,
    record_guard_intercept_audit, uninstall_coding_shield, CodingToolStatusDto,
    ShieldActionResultDto,
};
#[allow(unused_imports)]
pub use guard::{CodingGuardDecision, CodingGuardRemediation};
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
    OpenCode,
    Codex,
    Cline,
    VscodeCopilot,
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
        }
    }

    pub fn all() -> [Self; 7] {
        [
            Self::ClaudeCode,
            Self::Cursor,
            Self::Windsurf,
            Self::OpenCode,
            Self::Codex,
            Self::Cline,
            Self::VscodeCopilot,
        ]
    }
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
                .appdata_dir
                .join("Code")
                .join("User")
                .join("mcp.json"),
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
            CodingToolId::Codex => vec![self.home_dir.join(".codex").join("config.json")],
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

pub(crate) fn backups_root(vault_dir: &Path) -> PathBuf {
    vault_dir.join("coding_shield_backups")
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

pub(crate) fn hex_decode(hex: &str) -> Result<Vec<u8>, crate::ipc::IpcError> {
    let s = hex.trim();
    if s.len() % 2 != 0 {
        return Err(crate::ipc::IpcError::storage("十六进制备份长度非法"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let part = std::str::from_utf8(chunk)
            .map_err(|e| crate::ipc::IpcError::storage(format!("十六进制编码非法: {e}")))?;
        let byte = u8::from_str_radix(part, 16)
            .map_err(|e| crate::ipc::IpcError::storage(format!("十六进制解析失败: {e}")))?;
        out.push(byte);
    }
    Ok(out)
}
