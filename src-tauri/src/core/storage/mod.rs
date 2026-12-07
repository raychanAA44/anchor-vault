//! 存储层：冷资产内容寻址分块与 SQLCipher 关系真相库（单真源）。
//!
//! 物理隔离：
//! * 冷数据：SHA-256 内容寻址，独立 `Zstd + XChaCha20-Poly1305` 分块懒加载；
//! * 关系真相表：SQLCipher（WAL + FTS5），四种用途子密钥互不复用；
//! * V0.1 加密热图谱（`hot.rs`）已退役，生产启动路径不再打开任何热存储文件；
//! * 严禁明文 JSON / 明文 SQLite 落盘（`PlainSandboxStorage` 仅在 `cargo test` 的临时目录启用）。

pub mod cold;
pub mod envelope;
#[cfg(any(debug_assertions, test))]
pub mod keys;
pub mod sqlcipher;

#[cfg(test)]
use crate::core::models::VaultDocument;

/// V0.1 测试夹具接口：仅 `cargo test` 编译，生产启动路径已改为 SQLCipher 单真源。
#[cfg(test)]
pub trait VaultStorage: Send + Sync {
    fn load(&self) -> Result<crate::core::models::VaultDocument, String>;
    fn save(&self, doc: &crate::core::models::VaultDocument) -> Result<(), String>;
}

/// 仅测试用明文适配器：验证 `GraphStore` 的存取行为，绝不进入生产启动路径。
#[cfg(test)]
pub struct PlainSandboxStorage {
    path: std::path::PathBuf,
}

#[cfg(test)]
impl PlainSandboxStorage {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// 合法空文档（schema 必填字段齐备）。
    pub fn empty_document() -> VaultDocument {
        use crate::core::models::VaultMeta;
        VaultDocument {
            meta: VaultMeta {
                version: "1.0".to_string(),
                vault_id: "vault-v01-sandbox".to_string(),
                updated_at: 0,
                cold_blobs_index: Default::default(),
            },
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }
}

#[cfg(test)]
impl VaultStorage for PlainSandboxStorage {
    fn load(&self) -> Result<VaultDocument, String> {
        use std::fs;
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty_document())
            }
            Err(err) => {
                return Err(format!(
                    "failed to read sandbox file {}: {err}",
                    self.path.display()
                ))
            }
        };
        if raw.trim().is_empty() {
            return Err(format!("sandbox file {} is empty", self.path.display()));
        }
        let doc: VaultDocument = serde_json::from_str(&raw).map_err(|err| {
            format!(
                "failed to parse sandbox file {}: {err}",
                self.path.display()
            )
        })?;
        if doc.meta.version != "1.0" {
            return Err(format!(
                "sandbox file {} has unsupported version {}",
                self.path.display(),
                doc.meta.version
            ));
        }
        Ok(doc)
    }

    fn save(&self, doc: &VaultDocument) -> Result<(), String> {
        use std::fs;
        use std::io::Write;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!("failed to create sandbox dir {}: {err}", parent.display())
            })?;
        }
        let json = serde_json::to_string_pretty(doc)
            .map_err(|err| format!("failed to serialize sandbox document: {err}"))?;
        let tmp_path = self.path.with_extension("json.tmp");
        let write_result = (|| {
            let mut file = fs::File::create(&tmp_path)
                .map_err(|err| format!("failed to create temp file: {err}"))?;
            file.write_all(json.as_bytes())
                .map_err(|err| format!("failed to write temp file: {err}"))?;
            file.write_all(b"\n")
                .map_err(|err| format!("failed to finish temp file: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("failed to flush temp file: {err}"))?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fs::rename(&tmp_path, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to atomically replace sandbox file {}: {err}",
                self.path.display()
            )
        })
    }
}
