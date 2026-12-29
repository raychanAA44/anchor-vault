//! Anchor Vault 核心域：数据契约、加密内核、存储分层与 CH-02 单真源。
//!
//! 生产路径以 `storage::sqlcipher` 为唯一数据库真源，风险/暂存入口分别位于
//! `risk` 与 `staging`。`graph` / `ingest` / `models` 是 V0.1 冻结夹具，仅保留
//! 确定性图谱与表格导入解析回归，生产启动路径不引用其任何类型。

pub mod agentic_autofill;
pub mod ai_provider;
pub mod audit_chain;
pub mod autofill_index;
pub mod backup;
pub mod biometric;
pub mod bip39;
pub mod clipboard;
pub mod coding_shield;
pub mod crypto;
pub mod emergency_kit_pdf;
pub mod entities;
pub mod fingerprint;
pub mod import;
pub mod inward_search;
pub mod mcp_server;
pub mod net_probe;
pub mod nhi;
pub mod os_dialog;
// V0.1 图谱/导入夹具仍保留确定性解析与回归测试；生产启动路径不引用其任何类型。
// 由于 Cargo.toml 在本工单冻结，`calamine` / `csv` 必须保持生产依赖引用，
// 因此三模块按普通模块编译，并在文件级冻结 `dead_code` 允许，避免零告警被夹具噪声击穿。
pub mod graph;
pub mod ingest;
pub mod models;
pub mod native_bridge;
pub mod native_messaging;
pub mod paste_compiler;
pub mod passkey;
pub mod password_strength;
pub mod policy_engine;
pub mod privacy_toolbox;
pub mod quick_access;
pub mod risk;
pub mod shamir;
pub mod share_group;
pub mod shred_scanner;
pub mod spend_guard;
pub mod ssh_agent;
pub mod ssh_workshop;
pub mod staging;
pub mod statement_import;
pub mod storage;
pub mod sync;
pub mod totp;
pub mod travel_mode;
pub mod zeroize_alloc;

#[cfg(test)]
mod contract_tests;
