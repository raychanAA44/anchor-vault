//! Phase 3A · 备份与导出域。
//!
//! * `snapshot`：30 步同代次一致快照、全根集收集与回滚校验。
//! * `avbackup`：便携 `.avbackup` ZIP 导出与 24 词异机恢复。
//! * `capsule_export`：防锁定便携导出与 `<300KB` 离线 HTML 胶囊。
//! * `capsule_template`：离线胶囊 HTML 外壳与 CSP 哈希自检。

pub mod avbackup;
pub mod capsule_export;
pub mod capsule_template;
pub mod diagnostic_bundle;
pub mod snapshot;
