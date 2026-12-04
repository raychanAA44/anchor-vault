//! Phase 2A 邮件中枢核心域：离线解析、净化阅读、OTP 加盐冷块、侧车同步与发现。
//!
//! 本模块由 `lib.rs` 以 `#[path = "core/mail/mod.rs"]` 显式挂载，不改动
//! `core/mod.rs` 的冻结模块清单。

pub mod bridge;
pub mod extract;
pub mod ingest;
pub mod parser;
pub mod sanitize;

#[cfg(test)]
mod tests;
