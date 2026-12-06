//! 冷资产内容寻址分块：`SHA-256(明文)` 命名 + `Zstd + XChaCha20-Poly1305` 独立加密。
//!
//! 两阶段原子写入约定（CH-14）：调用方必须先 `put` 冷块并校验成功，再写关系表指针；
//! 崩溃最坏只留下无引用孤儿块，绝不会出现悬空引用。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zeroize::{Zeroize, Zeroizing};

use crate::core::crypto::{self, KEY_LEN};
use crate::core::entities::ColdBlobRef;

const MAGIC: &[u8; 8] = b"AVCOLD1\0";
const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 1 + 8;
const MAX_COLD_PLAINTEXT: usize = 256 * 1024 * 1024;
static COLD_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct ColdStore {
    dir: PathBuf,
    key: [u8; KEY_LEN],
    in_flight: Arc<Mutex<HashMap<String, usize>>>,
    gc_mutex: Arc<Mutex<()>>,
}

/// `put` 写块期间持有的活块引用计数守卫；最后一个守卫释放时移除条目。
pub struct InFlightColdGuard {
    in_flight: Arc<Mutex<HashMap<String, usize>>>,
    blob_id: String,
}

impl Drop for InFlightColdGuard {
    fn drop(&mut self) {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match map.get_mut(&self.blob_id) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                map.remove(&self.blob_id);
            }
            None => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ColdGcStats {
    pub scanned_blobs: u64,
    pub kept_by_root_set: u64,
    pub kept_by_grace_24h: u64,
    pub deleted_blobs: u64,
    pub aborted_reason: Option<String>,
    pub reclaimed_bytes: u64,
}

/// 解包后的加盐验证码：`code` 随作用域结束自动清零。
pub struct SaltedOtp {
    pub msg_id: String,
    pub code: Zeroizing<String>,
}

const SALTED_PREFIX: &[u8; 8] = b"AVSALT1\0";

impl std::fmt::Debug for ColdStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdStore")
            .field("dir", &self.dir)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for ColdStore {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ColdStore {
    pub fn new(data_dir: impl AsRef<Path>, key: [u8; KEY_LEN]) -> Result<Self, String> {
        let dir = data_dir.as_ref().join("cold");
        fs::create_dir_all(&dir)
            .map_err(|err| format!("创建冷块目录 {} 失败: {err}", dir.display()))?;
        Ok(Self {
            dir,
            key,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            gc_mutex: Arc::new(Mutex::new(())),
        })
    }

    /// 标记某冷块正在写入/读取；与 GC 的最终根集复核配合防止误删活块。
    pub fn track_in_flight(&self, blob_id: &str) -> Result<InFlightColdGuard, String> {
        validate_blob_id(blob_id)?;
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *map.entry(blob_id.to_string()).or_insert(0) += 1;
        drop(map);
        Ok(InFlightColdGuard {
            in_flight: Arc::clone(&self.in_flight),
            blob_id: blob_id.to_string(),
        })
    }

    pub fn put(&self, plaintext: &[u8], mime: Option<&str>) -> Result<ColdBlobRef, String> {
        if plaintext.len() > MAX_COLD_PLAINTEXT {
            return Err(format!(
                "冷块超过 {} 字节上限（实际 {} 字节）",
                MAX_COLD_PLAINTEXT,
                plaintext.len()
            ));
        }
        let blob_id = crypto::sha256_hex(plaintext);
        let path = self.path_for(&blob_id);
        let created_at = now_millis();
        let _in_flight = self.track_in_flight(&blob_id)?;

        if path.is_file() {
            self.verify_existing_blob(&blob_id)?;
            return Ok(ColdBlobRef {
                blob_id,
                byte_len: plaintext.len() as u64,
                mime: mime.map(str::to_string),
                created_at,
            });
        }

        let compressed = Zeroizing::new(
            zstd::bulk::compress(plaintext, 10)
                .map_err(|err| format!("冷块 Zstd 压缩失败: {err}"))?,
        );
        let header = Self::header(plaintext.len() as u64);
        let sealed = crypto::seal(
            &self.key,
            &Self::aad(&blob_id, &header),
            compressed.as_slice(),
        )
        .map_err(|err| format!("冷块加密失败: {err}"))?;

        let mut out = Vec::with_capacity(header.len() + sealed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&sealed);

        match self.write_atomic(&path, &out)? {
            ColdPublish::Created => {}
            ColdPublish::AlreadyPresent => self.verify_existing_blob(&blob_id)?,
        }
        Ok(ColdBlobRef {
            blob_id,
            byte_len: plaintext.len() as u64,
            mime: mime.map(str::to_string),
            created_at,
        })
    }

    fn verify_existing_blob(&self, blob_id: &str) -> Result<(), String> {
        let path = self.path_for(blob_id);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|err| format!("读取已存在冷块 {} 失败: {err}", path.display()))?;
        if !metadata.file_type().is_file() {
            return Err(format!(
                "已存在冷块 {} 不是普通文件，拒绝静默复用",
                path.display()
            ));
        }
        let verified = Zeroizing::new(self.get(blob_id).map_err(|err| {
            format!("已存在冷块 {blob_id} 校验失败，拒绝静默复用: {err}")
        })?);
        let _ = verified.len();
        Ok(())
    }

    /// 删除冷块（用于 OTP TTL 过期擦除）。返回 `true` 表示实际删除了文件。
    pub fn delete_blob(&self, blob_id: &str) -> Result<bool, String> {
        validate_blob_id(blob_id)?;
        let path = self.path_for(blob_id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("删除冷块 {} 失败: {err}", path.display())),
        }
    }

    /// 写入加盐验证码冷块：`{"msg_id","salt","code"}`。
    ///
    /// 盐使相同 6 位验证码在不同邮件中产生不同 `blob_id`，杜绝跨邮件碰撞与裸哈希彩虹表；
    /// `msg_id` 在解包时强制校验，防止把 A 邮件的 OTP 指针伪造成 B 邮件。
    pub fn put_salted_otp(
        &self,
        msg_id: &str,
        code: &str,
    ) -> Result<(ColdBlobRef, String), String> {
        if msg_id.trim().is_empty() {
            return Err("验证码冷块 msg_id 不得为空".to_string());
        }
        if !(4..=8).contains(&code.len()) || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("验证码必须是 4..=8 位数字".to_string());
        }
        let salt_bytes = crypto::random_bytes::<16>().map_err(|err| err.to_string())?;
        let salt = crypto::hex_encode(&salt_bytes);
        let payload = serde_json::json!({
            "msg_id": msg_id,
            "salt": salt,
            "code": code,
        });
        let bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|err| format!("序列化加盐验证码失败: {err}"))?,
        );
        let blob = self.put(bytes.as_slice(), Some("application/json"))?;
        Ok((blob, salt))
    }

    /// 读取并校验加盐验证码结构；返回 `None` 表示不是 OTP 冷块。
    pub fn open_salted_otp_value(&self, blob_id: &str) -> Result<Option<SaltedOtp>, String> {
        let bytes = Zeroizing::new(self.get(blob_id)?);
        let value: serde_json::Value = match serde_json::from_slice(bytes.as_slice()) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let msg_id = value.get("msg_id").and_then(|v| v.as_str());
        let salt = value.get("salt").and_then(|v| v.as_str());
        let code = value.get("code").and_then(|v| v.as_str());
        match (msg_id, salt, code) {
            (Some(msg_id), Some(salt), Some(code))
                if salt.len() == 32
                    && salt.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && (4..=8).contains(&code.len())
                    && code.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Ok(Some(SaltedOtp {
                    msg_id: msg_id.to_string(),
                    code: Zeroizing::new(code.to_string()),
                }))
            }
            _ => Ok(None),
        }
    }

    /// 解包验证码并强制校验 `msg_id`；不匹配立即报错（伪造指针）。
    pub fn open_salted_otp(
        &self,
        blob_id: &str,
        expected_msg_id: &str,
    ) -> Result<Option<Zeroizing<String>>, String> {
        match self.open_salted_otp_value(blob_id)? {
            None => Ok(None),
            Some(otp) if otp.msg_id == expected_msg_id => Ok(Some(otp.code)),
            Some(_) => Err("OTP 冷块 msg_id 与邮件记录不匹配（疑似伪造）".to_string()),
        }
    }

    /// 为原始 EML / 正文写入逐邮件加盐副本（`AVSALT1\0 + 16 字节盐 + 原文`）。
    ///
    /// 同一封 OTP 邮件重复导入时不会因内容相同而复用同一 `blob_id`；
    /// 过期擦除时可独立删除，不影响 `sanitized_html_ref` 阅读副本。
    pub fn put_salted_bytes(&self, _msg_id: &str, plaintext: &[u8]) -> Result<ColdBlobRef, String> {
        let salt = crypto::random_bytes::<16>().map_err(|err| err.to_string())?;
        let mut payload = Vec::with_capacity(SALTED_PREFIX.len() + salt.len() + plaintext.len());
        payload.extend_from_slice(SALTED_PREFIX);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(plaintext);
        let result = self.put(&payload, None);
        payload.zeroize();
        result
    }

    /// 读取逐邮件加盐副本并剥离盐前缀。
    pub fn open_salted_bytes(&self, blob_id: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let raw = Zeroizing::new(self.get(blob_id)?);
        let header_len = SALTED_PREFIX.len() + 16;
        if raw.len() < header_len || &raw[..SALTED_PREFIX.len()] != SALTED_PREFIX {
            return Err("加盐冷块头部不匹配".to_string());
        }
        Ok(Zeroizing::new(raw[header_len..].to_vec()))
    }

    /// 只读冷块元信息（不解封明文）：`byte_len` 来自块头，`created_at` 取文件修改时间。
    ///
    /// 该辅助方法供 `field_history` 在记录高敏字段变更时补齐 `ColdBlobRef`，
    /// 避免为写一条历史而解封敏感原文。
    pub fn stat(&self, blob_id: &str) -> Result<ColdBlobRef, String> {
        validate_blob_id(blob_id)?;
        let path = self.path_for(blob_id);
        let metadata = fs::metadata(&path)
            .map_err(|err| format!("读取冷块元信息 {} 失败: {err}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("冷块 {} 不是普通文件", path.display()));
        }
        let mut header = [0u8; HEADER_LEN];
        {
            use std::io::Read;
            let mut file = fs::File::open(&path)
                .map_err(|err| format!("打开冷块 {} 失败: {err}", path.display()))?;
            file.read_exact(&mut header)
                .map_err(|err| format!("读取冷块头部 {} 失败: {err}", path.display()))?;
        }
        if &header[..MAGIC.len()] != MAGIC {
            return Err("冷块魔数不匹配".to_string());
        }
        if header[MAGIC.len()] != VERSION {
            return Err("冷块版本不受支持".to_string());
        }
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&header[MAGIC.len() + 1..HEADER_LEN]);
        let byte_len = u64::from_le_bytes(len_bytes);
        let created_at = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or_else(now_millis);
        Ok(ColdBlobRef {
            blob_id: blob_id.to_string(),
            byte_len,
            mime: None,
            created_at,
        })
    }

    pub fn get(&self, blob_id: &str) -> Result<Vec<u8>, String> {
        validate_blob_id(blob_id)?;
        let path = self.path_for(blob_id);
        let bytes =
            fs::read(&path).map_err(|err| format!("读取冷块 {} 失败: {err}", path.display()))?;
        if bytes.len() < HEADER_LEN + crypto::NONCE_LEN + crypto::TAG_LEN {
            return Err("冷块头部损坏".to_string());
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return Err("冷块魔数不匹配".to_string());
        }
        if bytes[MAGIC.len()] != VERSION {
            return Err("冷块版本不受支持".to_string());
        }

        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&bytes[MAGIC.len() + 1..HEADER_LEN]);
        let original_len = u64::from_le_bytes(len_bytes) as usize;
        if original_len > MAX_COLD_PLAINTEXT {
            return Err("冷块声明长度超过上限，拒绝解压".to_string());
        }
        let header = &bytes[..HEADER_LEN];
        let compressed = Zeroizing::new(
            crypto::open(&self.key, &Self::aad(blob_id, header), &bytes[HEADER_LEN..])
                .map_err(|err| format!("冷块解密失败: {err}"))?,
        );
        let plaintext = Zeroizing::new(
            zstd::bulk::decompress(compressed.as_slice(), original_len)
                .map_err(|err| format!("冷块 Zstd 解压失败: {err}"))?,
        );
        if plaintext.len() != original_len {
            return Err("冷块解压长度与头部不一致".to_string());
        }
        if crypto::sha256_hex(plaintext.as_slice()) != blob_id {
            return Err("冷块 SHA-256 校验失败（内容被篡改）".to_string());
        }
        Ok(plaintext.to_vec())
    }

    pub fn path_for(&self, blob_id: &str) -> PathBuf {
        self.dir.join(format!("{blob_id}.blob"))
    }

    fn header(original_len: u64) -> Vec<u8> {
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(VERSION);
        header.extend_from_slice(&original_len.to_le_bytes());
        header
    }

    fn aad(blob_id: &str, header: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(header.len() + blob_id.len());
        aad.extend_from_slice(header);
        aad.extend_from_slice(blob_id.as_bytes());
        aad
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<ColdPublish, String> {
        let blob_id = path
            .file_stem()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_string());
        let sequence = COLD_TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let tmp = self.dir.join(format!(
            ".{blob_id}.{}.{sequence}.coldtmp",
            std::process::id()
        ));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|err| format!("创建冷块临时文件失败: {err}"))?;
            file.write_all(bytes)
                .map_err(|err| format!("写入冷块临时文件失败: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("刷盘冷块临时文件失败: {err}"))?;
            Ok(())
        })();
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        // `hard_link` 是不覆盖发布：目标已存在时返回 AlreadyExists，绝不覆盖现有块；
        // Unix `rename` 会静默覆盖，因此不能用于并发去重发布。
        match fs::hard_link(&tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                sync_directory_best_effort(&self.dir);
                Ok(ColdPublish::Created)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Ok(ColdPublish::AlreadyPresent)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                Err(format!("原子发布冷块 {} 失败: {err}", path.display()))
            }
        }
    }

    /// 全根集防竞态 GC：初次筛选后用 `gc_mutex` 复核根集与活块集合再删除。
    pub fn run_orphan_gc<F>(
        &self,
        root_collector: F,
        grace_ms: u64,
        now_ms: i64,
    ) -> ColdGcStats
    where
        F: Fn() -> Result<HashSet<String>, String>,
    {
        let mut stats = ColdGcStats::default();
        let roots = match root_collector() {
            Ok(roots) => roots,
            Err(reason) => {
                stats.aborted_reason = Some(reason);
                return stats;
            }
        };
        let in_flight = self.in_flight_snapshot();

        let Ok(entries) = fs::read_dir(&self.dir) else {
            return stats;
        };
        let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(blob_id) = standard_blob_id(&file_name) else {
                continue;
            };
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            stats.scanned_blobs += 1;
            let Some(mtime_ms) = metadata_millis(&metadata) else {
                continue;
            };
            if roots.contains(blob_id) || in_flight.contains_key(blob_id) {
                stats.kept_by_root_set += 1;
                continue;
            }
            if mtime_ms as i128 + grace_ms as i128 > now_ms as i128 {
                stats.kept_by_grace_24h += 1;
                continue;
            }
            candidates.push((blob_id.to_string(), entry.path(), metadata.len()));
        }

        if candidates.is_empty() {
            return stats;
        }

        let _gc_guard = self
            .gc_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let final_roots = match root_collector() {
            Ok(roots) => roots,
            Err(reason) => {
                stats.aborted_reason = Some(reason);
                return stats;
            }
        };
        let final_in_flight = self.in_flight_snapshot();
        for (blob_id, path, byte_len) in candidates {
            if final_roots.contains(&blob_id) || final_in_flight.contains_key(&blob_id) {
                stats.kept_by_root_set += 1;
                continue;
            }
            if let Ok(metadata) = fs::metadata(&path) {
                if let Some(current_mtime) = metadata_millis(&metadata) {
                    if current_mtime as i128 + grace_ms as i128 > now_ms as i128 {
                        stats.kept_by_grace_24h += 1;
                        continue;
                    }
                }
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    stats.deleted_blobs += 1;
                    stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(byte_len);
                }
                Err(err) => {
                    stats.aborted_reason =
                        Some(format!("删除孤儿冷块 {} 失败: {err}", path.display()));
                    break;
                }
            }
        }
        stats
    }

    fn in_flight_snapshot(&self) -> HashMap<String, usize> {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

enum ColdPublish {
    Created,
    AlreadyPresent,
}

fn standard_blob_id(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".blob")?;
    if stem.len() != 64 {
        return None;
    }
    stem.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        .then_some(stem)
}

fn metadata_millis(metadata: &fs::Metadata) -> Option<i64> {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as i64)
}

fn sync_directory_best_effort(dir: &Path) {
    let _ = fs::File::open(dir).and_then(|directory| directory.sync_all());
}

fn validate_blob_id(blob_id: &str) -> Result<(), String> {
    if blob_id.len() != 64
        || !blob_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("冷块 ID 必须是 64 位小写十六进制 SHA-256".to_string());
    }
    Ok(())
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-cold-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_and_dedup() {
        let dir = temp_dir("roundtrip");
        let store = ColdStore::new(&dir, [5u8; KEY_LEN]).unwrap();
        let payload = b"-----BEGIN PRIVATE KEY-----secret-----END PRIVATE KEY-----";

        let first = store.put(payload, Some("application/x-pem-file")).unwrap();
        let second = store.put(payload, Some("application/x-pem-file")).unwrap();
        assert_eq!(first.blob_id, second.blob_id);
        assert_eq!(first.blob_id, crypto::sha256_hex(payload));
        assert_eq!(store.get(&first.blob_id).unwrap(), payload);

        let raw = fs::read(store.path_for(&first.blob_id)).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"PRIVATE KEY"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tamper_and_wrong_key_are_rejected() {
        let dir = temp_dir("tamper");
        let store = ColdStore::new(&dir, [6u8; KEY_LEN]).unwrap();
        let blob = store.put(b"attachment-bytes", None).unwrap();

        let other = ColdStore::new(&dir, [7u8; KEY_LEN]).unwrap();
        assert!(other.get(&blob.blob_id).is_err());

        let path = store.path_for(&blob.blob_id);
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, raw).unwrap();
        assert!(store.get(&blob.blob_id).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_sha256_blob_id() {
        let dir = temp_dir("badid");
        let store = ColdStore::new(&dir, [8u8; KEY_LEN]).unwrap();
        assert!(store.get("../../etc/passwd").is_err());
        assert!(store.get("ABCDEF").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn salted_otp_is_unique_and_verifies_msg_id() {
        let dir = temp_dir("otp");
        let store = ColdStore::new(&dir, [3u8; KEY_LEN]).unwrap();
        let (first, salt_a) = store.put_salted_otp("mail_a", "123456").unwrap();
        let (second, salt_b) = store.put_salted_otp("mail_b", "123456").unwrap();
        assert_ne!(first.blob_id, second.blob_id);
        assert_ne!(salt_a, salt_b);
        let opened = store
            .open_salted_otp(&first.blob_id, "mail_a")
            .unwrap()
            .unwrap();
        assert_eq!(opened.as_str(), "123456");
        assert!(store.open_salted_otp(&first.blob_id, "mail_b").is_err());
        assert!(store
            .open_salted_otp(&second.blob_id, "mail_b")
            .unwrap()
            .is_some());
        let raw = store.get(&first.blob_id).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value.get("salt").unwrap().as_str().unwrap().len(), 32);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn salted_bytes_differ_and_delete_blob_works() {
        let dir = temp_dir("saltedbytes");
        let store = ColdStore::new(&dir, [4u8; KEY_LEN]).unwrap();
        let a = store.put_salted_bytes("mail_a", b"identical body").unwrap();
        let b = store.put_salted_bytes("mail_b", b"identical body").unwrap();
        assert_ne!(a.blob_id, b.blob_id);
        assert_eq!(
            store.open_salted_bytes(&a.blob_id).unwrap().as_slice(),
            b"identical body"
        );
        assert!(store.delete_blob(&a.blob_id).unwrap());
        assert!(!store.delete_blob(&a.blob_id).unwrap());
        assert!(store.get(&a.blob_id).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_put_dedups_and_reuses_valid_blob() {
        let dir = temp_dir("concurrent");
        let store = ColdStore::new(&dir, [9u8; KEY_LEN]).unwrap();
        let payload = b"concurrent cold payload with enough entropy 0123456789";
        let ids = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| store.put(payload, None).unwrap().blob_id))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(ids.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(store.get(&ids[0]).unwrap(), payload);
        let blob_count = fs::read_dir(&store.dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".blob"))
            .count();
        assert_eq!(blob_count, 1, "并发 put 必须只发布一个冷块");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_existing_blob_is_never_silently_reused() {
        let dir = temp_dir("corrupt-existing");
        let store = ColdStore::new(&dir, [10u8; KEY_LEN]).unwrap();
        let payload = b"payload that will be corrupted on disk";
        let blob_id = crypto::sha256_hex(payload);
        let path = store.path_for(&blob_id);
        fs::write(&path, b"definitely-not-a-cold-blob").unwrap();

        match store.put(payload, None) {
            Ok(_) => panic!("损坏冷块绝不能被静默复用"),
            Err(err) => assert!(err.contains("拒绝静默复用"), "unexpected error: {err}"),
        }
        assert_eq!(fs::read(&path).unwrap(), b"definitely-not-a-cold-blob");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_honours_24h_grace_and_in_flight_guard() {
        let dir = temp_dir("gc-grace");
        let store = ColdStore::new(&dir, [11u8; KEY_LEN]).unwrap();
        let blob = store.put(b"orphan candidate", None).unwrap();
        let path = store.path_for(&blob.blob_id);
        let base_ms = metadata_millis(&fs::metadata(&path).unwrap()).unwrap();
        let grace_ms = 24 * 60 * 60 * 1000;

        let stats = store.run_orphan_gc(
            || Ok(HashSet::new()),
            grace_ms,
            base_ms + 23 * 60 * 60 * 1000 + 59 * 60 * 1000,
        );
        assert_eq!(stats.kept_by_grace_24h, 1);
        assert_eq!(stats.deleted_blobs, 0);
        assert!(path.exists());

        let guard = store.track_in_flight(&blob.blob_id).unwrap();
        let later = base_ms + 24 * 60 * 60 * 1000 + 60 * 60 * 1000;
        let stats = store.run_orphan_gc(|| Ok(HashSet::new()), 0, later);
        assert_eq!(stats.kept_by_root_set, 1);
        assert_eq!(stats.deleted_blobs, 0);
        assert!(path.exists());
        drop(guard);

        let stats = store.run_orphan_gc(|| Ok(HashSet::new()), 0, later);
        assert_eq!(stats.deleted_blobs, 1);
        assert!(stats.reclaimed_bytes > 0);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_root_collector_failure_is_fail_closed() {
        let dir = temp_dir("gc-roots");
        let store = ColdStore::new(&dir, [12u8; KEY_LEN]).unwrap();
        let blob = store.put(b"live blob protected by roots", None).unwrap();
        let path = store.path_for(&blob.blob_id);

        let stats = store.run_orphan_gc(|| Err("root table unavailable".to_string()), 0, i64::MAX);
        assert_eq!(stats.deleted_blobs, 0);
        assert!(stats.aborted_reason.is_some());
        assert!(path.exists());

        let calls = std::sync::atomic::AtomicUsize::new(0);
        let stats = store.run_orphan_gc(
            || {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(HashSet::new())
                } else {
                    Err("second root pass failed".to_string())
                }
            },
            0,
            i64::MAX,
        );
        assert_eq!(stats.deleted_blobs, 0);
        assert!(stats.aborted_reason.is_some());
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gc_ignores_nonstandard_files() {
        let dir = temp_dir("gc-nonstandard");
        let store = ColdStore::new(&dir, [13u8; KEY_LEN]).unwrap();
        let upper = format!("{}.blob", "A".repeat(64));
        fs::write(store.dir.join("README.txt"), b"keep").unwrap();
        fs::write(store.dir.join("short.blob"), b"keep").unwrap();
        fs::write(store.dir.join(upper), b"keep").unwrap();

        let stats = store.run_orphan_gc(|| Ok(HashSet::new()), 0, i64::MAX);
        assert_eq!(stats.scanned_blobs, 0);
        assert_eq!(stats.deleted_blobs, 0);
        assert!(store.dir.join("README.txt").exists());
        assert!(store.dir.join("short.blob").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
