//! 热图谱加密块：`MessagePack + Zstd + XChaCha20-Poly1305`，单文件原子落盘。
//!
//! 红线：热数据常驻内存目标 `< 1 MiB`；超过上限必须拒绝写入并提示冷分块，
//! 绝不允许退化为明文 JSON。旧版 `dev_sandbox.json` 仅通过一次性迁移读取并删除。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use crate::core::crypto::{self, KEY_LEN};
use crate::core::models::{VaultDocument, VaultMeta};

use super::VaultStorage;

const MAGIC: &[u8; 8] = b"AVHOT01\0";
const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 1;
const MAX_HOT_PLAINTEXT: usize = 1024 * 1024;
const HOT_FILE_NAME: &str = "hot_graph.avh";

pub struct EncryptedHotStore {
    path: PathBuf,
    key: [u8; KEY_LEN],
}

impl std::fmt::Debug for EncryptedHotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedHotStore")
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for EncryptedHotStore {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl EncryptedHotStore {
    pub fn new(data_dir: impl AsRef<Path>, key: [u8; KEY_LEN]) -> Result<Self, String> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)
            .map_err(|err| format!("创建热存储目录 {} 失败: {err}", dir.display()))?;
        Ok(Self {
            path: dir.join(HOT_FILE_NAME),
            key,
        })
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn empty_document() -> VaultDocument {
        VaultDocument {
            meta: VaultMeta {
                version: "1.0".to_string(),
                vault_id: "vault-v01-encrypted".to_string(),
                updated_at: 0,
                cold_blobs_index: Default::default(),
            },
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// 一次性迁移旧版明文 `dev_sandbox.json`：成功加密落盘后才删除明文文件。
    /// 返回是否发生了迁移。
    pub fn migrate_legacy_json(&self, legacy_path: &Path) -> Result<bool, String> {
        if self.path.is_file() {
            if legacy_path.is_file() {
                return Err(format!(
                    "检测到加密热存储 {} 与旧版明文沙盒 {} 同时存在；\
                     为避免明文残留或误覆盖，拒绝自动处理，请人工确认保留哪一份",
                    self.path.display(),
                    legacy_path.display()
                ));
            }
            return Ok(false);
        }
        if !legacy_path.is_file() {
            return Ok(false);
        }
        let raw = fs::read_to_string(legacy_path)
            .map_err(|err| format!("读取旧版明文沙盒 {} 失败: {err}", legacy_path.display()))?;
        let doc: VaultDocument = serde_json::from_str(&raw)
            .map_err(|err| format!("旧版明文沙盒解析失败，拒绝迁移: {err}"))?;
        self.save(&doc)?;
        fs::remove_file(legacy_path).map_err(|err| {
            format!(
                "加密迁移已写入，但删除旧版明文沙盒 {} 失败: {err}",
                legacy_path.display()
            )
        })?;
        Ok(true)
    }

    fn aad() -> Vec<u8> {
        let mut aad = Vec::with_capacity(HEADER_LEN);
        aad.extend_from_slice(MAGIC);
        aad.push(VERSION);
        aad
    }
}

impl VaultStorage for EncryptedHotStore {
    fn load(&self) -> Result<VaultDocument, String> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty_document())
            }
            Err(err) => return Err(format!("读取热存储 {} 失败: {err}", self.path.display())),
        };

        if bytes.len() < HEADER_LEN + crypto::NONCE_LEN + crypto::TAG_LEN {
            return Err(format!("热存储 {} 头部损坏", self.path.display()));
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return Err(format!("热存储 {} 魔数不匹配", self.path.display()));
        }
        if bytes[MAGIC.len()] != VERSION {
            return Err(format!("热存储 {} 版本不受支持", self.path.display()));
        }

        let plaintext = Zeroizing::new(
            crypto::open(&self.key, &Self::aad(), &bytes[HEADER_LEN..])
                .map_err(|err| format!("热存储解密失败: {err}"))?,
        );
        let packed = Zeroizing::new(
            zstd::bulk::decompress(plaintext.as_slice(), MAX_HOT_PLAINTEXT)
                .map_err(|err| format!("热存储 Zstd 解压失败: {err}"))?,
        );
        let doc: VaultDocument = rmp_serde::from_slice(packed.as_slice())
            .map_err(|err| format!("热存储 MessagePack 解码失败: {err}"))?;
        if doc.meta.version != "1.0" {
            return Err(format!(
                "热存储版本 {} 不受支持（期望 1.0）",
                doc.meta.version
            ));
        }
        Ok(doc)
    }

    fn save(&self, doc: &VaultDocument) -> Result<(), String> {
        let packed = Zeroizing::new(
            rmp_serde::to_vec_named(doc)
                .map_err(|err| format!("热存储 MessagePack 编码失败: {err}"))?,
        );
        if packed.len() > MAX_HOT_PLAINTEXT {
            return Err(format!(
                "热数据超过 {} 字节上限（实际 {} 字节），必须拆分为冷块",
                MAX_HOT_PLAINTEXT,
                packed.len()
            ));
        }

        let compressed = Zeroizing::new(
            zstd::bulk::compress(packed.as_slice(), 10)
                .map_err(|err| format!("热存储 Zstd 压缩失败: {err}"))?,
        );
        let sealed = crypto::seal(&self.key, &Self::aad(), compressed.as_slice())
            .map_err(|err| format!("热存储加密失败: {err}"))?;

        let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&sealed);

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("创建热存储目录 {} 失败: {err}", parent.display()))?;
        }
        let tmp = self.path.with_extension("avh.tmp");
        let write_result = (|| {
            let mut file =
                fs::File::create(&tmp).map_err(|err| format!("创建热存储临时文件失败: {err}"))?;
            file.write_all(&out)
                .map_err(|err| format!("写入热存储临时文件失败: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("刷盘热存储临时文件失败: {err}"))?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            format!("原子替换热存储 {} 失败: {err}", self.path.display())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-hot-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_doc(vault_id: &str) -> VaultDocument {
        let mut doc = EncryptedHotStore::empty_document();
        doc.meta.vault_id = vault_id.to_string();
        doc.meta.updated_at = 1_700_000_000_000;
        doc
    }

    #[test]
    fn encrypted_roundtrip_hides_plaintext() {
        let dir = temp_dir("roundtrip");
        let store = EncryptedHotStore::new(&dir, [42u8; KEY_LEN]).unwrap();
        let doc = sample_doc("vault-secret-marker");
        store.save(&doc).unwrap();

        let raw = fs::read(store.path()).unwrap();
        assert!(!raw
            .windows("vault-secret-marker".len())
            .any(|w| w == b"vault-secret-marker"));
        assert!(raw.starts_with(MAGIC));

        let loaded = store.load().unwrap();
        assert_eq!(loaded.meta.vault_id, "vault-secret-marker");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_key_and_tamper_are_rejected() {
        let dir = temp_dir("tamper");
        let store = EncryptedHotStore::new(&dir, [1u8; KEY_LEN]).unwrap();
        store.save(&sample_doc("tamper-test")).unwrap();

        let other = EncryptedHotStore::new(&dir, [2u8; KEY_LEN]).unwrap();
        assert!(other.load().is_err());

        let mut raw = fs::read(store.path()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(store.path(), raw).unwrap();
        assert!(store.load().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_is_migrated_and_removed() {
        let dir = temp_dir("legacy");
        let legacy = dir.join("dev_sandbox.json");
        fs::write(
            &legacy,
            serde_json::to_vec(&sample_doc("legacy-vault")).unwrap(),
        )
        .unwrap();

        let store = EncryptedHotStore::new(&dir, [7u8; KEY_LEN]).unwrap();
        assert!(store.migrate_legacy_json(&legacy).unwrap());
        assert!(!legacy.exists());
        assert_eq!(store.load().unwrap().meta.vault_id, "legacy-vault");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn both_encrypted_and_plaintext_files_require_manual_resolution() {
        let dir = temp_dir("both");
        let legacy = dir.join("dev_sandbox.json");
        fs::write(
            &legacy,
            serde_json::to_vec(&sample_doc("legacy-vault")).unwrap(),
        )
        .unwrap();

        let store = EncryptedHotStore::new(&dir, [8u8; KEY_LEN]).unwrap();
        store.save(&sample_doc("encrypted-vault")).unwrap();
        assert!(store.migrate_legacy_json(&legacy).is_err());
        assert!(legacy.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_payload_above_limit_is_rejected() {
        let dir = temp_dir("oversize");
        let store = EncryptedHotStore::new(&dir, [9u8; KEY_LEN]).unwrap();
        let mut doc = sample_doc("oversize");
        doc.meta.vault_id = "x".repeat(MAX_HOT_PLAINTEXT + 64);
        assert!(store.save(&doc).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_returns_empty_document() {
        let dir = temp_dir("missing");
        let store = EncryptedHotStore::new(&dir, [3u8; KEY_LEN]).unwrap();
        let doc = store.load().unwrap();
        assert!(doc.nodes.is_empty());
        assert!(doc.edges.is_empty());
        assert!(doc.meta.cold_blobs_index.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
