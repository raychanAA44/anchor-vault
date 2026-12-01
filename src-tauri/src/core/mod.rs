//! Anchor Vault 核心域：数据契约、加密内核、存储分层、热图谱、离线导入与暂存闸。

pub mod crypto;
pub mod entities;
pub mod fingerprint;
pub mod graph;
pub mod ingest;
pub mod models;
pub mod staging;
pub mod storage;

#[cfg(test)]
mod contract_tests;
