//! Anchor Vault 纯 Rust 离线共享核（零 Tauri / 零 SQLCipher / 零网络）。
//!
//! 承载 Coding Shield 规则评估、`.avignore`、Hook 评估与受控子进程净室隔离，
//! 供桌面主单体 `anchor-vault` 与独立 `anchor-mcp-bridge` 侧车共同复用。

pub mod avignore;
pub mod cleanroom;
pub mod git_hook;
pub mod guard_eval;
pub mod rules;

pub use cleanroom::{
    apply_cleanroom_env, configure_isolated_process_group, scrub_secret_four_encodings,
    validate_allowed_program, JobHandle, FORBIDDEN_SHELL_BASENAMES,
};
pub use git_hook::{
    remove_installed_pre_commit_hook, render_installed_pre_commit_hook, scan_staged_git_diff,
    GitPreCommitFinding, GitPreCommitReport, GIT_HOOK_BEGIN_MARKER, GIT_HOOK_END_MARKER,
};
pub use guard_eval::{
    evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore, CodingGuardDecision,
    CodingGuardRemediation,
};
