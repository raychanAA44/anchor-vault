//! CH-02 IPC 命令层薄门面。
//!
//! 实现已按域拆分至 `crate::commands`；本文件仅保留兼容重导出，
//! 以维持 `crate::commands_ch02::*` 既有路径与 Tauri 处理器注册。

pub use crate::commands::*;
