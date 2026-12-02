//! Anchor Vault 核心域：数据契约、加密内核、存储分层与 CH-02 单真源。
//!
//! `graph` / `ingest` / `models` / `staging` 为 V0.1 过渡模块，批 1 已从生产
//! 启动路径摘除，留待批 2 `P1A-BE-RISK` 清理；过渡期统一 `allow(dead_code)`
//! 保证 `cargo check` 零告警。

pub mod crypto;
pub mod entities;
pub mod fingerprint;
#[allow(dead_code)]
pub mod graph;
#[allow(dead_code)]
pub mod ingest;
#[allow(dead_code)]
pub mod models;
#[allow(dead_code)]
pub mod staging;
pub mod storage;

#[cfg(test)]
mod contract_tests;
