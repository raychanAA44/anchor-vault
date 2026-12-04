//! 冷资产内容寻址分块：`SHA-256(明文)` 命名 + `Zstd + XChaCha20-Poly1305` 独立加密。
//!
//! 两阶段原子写入约定（CH-14）：调用方必须先 `put` 冷块并校验成功，再写关系表指针；
//! 崩溃最坏只留下无引用孤儿块，绝不会出现悬空引用。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use crate::core::crypto::{self, KEY_LEN};
use crate::core::entities::ColdBlobRef;

const MAGIC: &[u8; 8] = b"AVCOLD1\0";
const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 1 + 8;
const MAX_COLD_PLAINTEXT: usize = 256 * 1024 * 1024;

pub struct ColdStore {
    dir: PathBuf,
    key: [u8; KEY_LEN],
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
        Ok(Self { dir, key })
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

        if path.is_file() {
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

        self.write_atomic(&path, &out)?;
        Ok(ColdBlobRef {
            blob_id,
            byte_len: plaintext.len() as u64,
            mime: mime.map(str::to_string),
            created_at,
        })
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

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        let tmp = path.with_extension("blob.tmp");
        let result = (|| {
            let mut file =
                fs::File::create(&tmp).map_err(|err| format!("创建冷块临时文件失败: {err}"))?;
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
        match fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(_err) if path.is_file() => {
                // 并发去重：另一线程已写入相同内容，直接复用。
                let _ = fs::remove_file(&tmp);
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                Err(format!("原子替换冷块 {} 失败: {err}", path.display()))
            }
        }
    }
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
}
