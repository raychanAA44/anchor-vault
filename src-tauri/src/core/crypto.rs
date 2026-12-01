//! 密码学原子层：Argon2id 主密钥派生、HKDF 子密钥隔离、XChaCha20-Poly1305 封装与 SHA-256。
//!
//! 红线约束：
//! * 所有承载密钥的结构体必须 `Zeroize + ZeroizeOnDrop`，`Debug` 只输出占位符；
//! * 数据库、热块、冷块、邮件凭证使用互不相同的 HKDF 子密钥；
//! * 任何 AEAD 解封失败都统一返回同一种错误，避免区分「密钥错误 / 数据被篡改」的侧信道。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// CH-14 规定的最低强度：64 MiB / 3 次迭代 / 并行度 ≤ 4。
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

const HKDF_DOMAIN_DB: &[u8] = b"anchor-vault/sqlcipher/v1";
const HKDF_DOMAIN_HOT: &[u8] = b"anchor-vault/hot-graph/v1";
const HKDF_DOMAIN_COLD: &[u8] = b"anchor-vault/cold-blob/v1";
const HKDF_DOMAIN_MAIL: &[u8] = b"anchor-vault/mail-credential/v1";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("argon2 参数非法: {0}")]
    InvalidParams(String),
    #[error("主密钥派生失败")]
    KdfFailed,
    #[error("随机源不可用: {0}")]
    RandomUnavailable(String),
    #[error("加密失败")]
    EncryptFailed,
    #[error("解密失败（密钥错误或数据已被篡改）")]
    DecryptFailed,
    #[error("密文长度非法")]
    InvalidPayload,
}

/// 32 字节主密钥。禁止实现 `Clone`/`Serialize`，离开作用域即清零。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// 四域隔离子密钥。数据库与热块/冷块/邮件凭证互不复用。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SubKeys {
    db: [u8; KEY_LEN],
    hot: [u8; KEY_LEN],
    cold: [u8; KEY_LEN],
    mail: [u8; KEY_LEN],
}

impl std::fmt::Debug for SubKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SubKeys(<redacted>)")
    }
}

impl SubKeys {
    pub fn db(&self) -> &[u8; KEY_LEN] {
        &self.db
    }
    pub fn hot(&self) -> &[u8; KEY_LEN] {
        &self.hot
    }
    pub fn cold(&self) -> &[u8; KEY_LEN] {
        &self.cold
    }
    pub fn mail(&self) -> &[u8; KEY_LEN] {
        &self.mail
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out)
        .map_err(|err| CryptoError::RandomUnavailable(err.to_string()))?;
    Ok(out)
}

pub fn derive_master_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<MasterKey, CryptoError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(MasterKey(out))
}

pub fn derive_master_key_default(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<MasterKey, CryptoError> {
    derive_master_key(
        passphrase,
        salt,
        DEFAULT_ARGON2_MEMORY_KIB,
        DEFAULT_ARGON2_ITERATIONS,
        DEFAULT_ARGON2_PARALLELISM,
    )
}

pub fn derive_subkeys(master: &MasterKey, salt: &[u8]) -> Result<SubKeys, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), master.as_bytes());
    let mut keys = SubKeys {
        db: [0u8; KEY_LEN],
        hot: [0u8; KEY_LEN],
        cold: [0u8; KEY_LEN],
        mail: [0u8; KEY_LEN],
    };

    let result: Result<(), CryptoError> = (|| {
        hkdf.expand(HKDF_DOMAIN_DB, &mut keys.db)
            .map_err(|_| CryptoError::KdfFailed)?;
        hkdf.expand(HKDF_DOMAIN_HOT, &mut keys.hot)
            .map_err(|_| CryptoError::KdfFailed)?;
        hkdf.expand(HKDF_DOMAIN_COLD, &mut keys.cold)
            .map_err(|_| CryptoError::KdfFailed)?;
        hkdf.expand(HKDF_DOMAIN_MAIL, &mut keys.mail)
            .map_err(|_| CryptoError::KdfFailed)?;
        Ok(())
    })();

    if result.is_err() {
        keys.zeroize();
        return Err(CryptoError::KdfFailed);
    }
    Ok(keys)
}

/// 返回 `nonce || ciphertext || tag`。AAD 必须由调用方绑定用途与文件头。
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(&nonce_bytes);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

pub fn open(key: &[u8; KEY_LEN], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidPayload);
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::DecryptFailed)?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_is_deterministic_and_salt_sensitive() {
        // 测试用低内存参数，避免 CI 上 64MiB × 多次拖慢。
        let salt = [7u8; SALT_LEN];
        let a = derive_master_key(b"correct horse", &salt, 8 * 1024, 1, 1).unwrap();
        let b = derive_master_key(b"correct horse", &salt, 8 * 1024, 1, 1).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());

        let other_salt = [8u8; SALT_LEN];
        let c = derive_master_key(b"correct horse", &other_salt, 8 * 1024, 1, 1).unwrap();
        assert_ne!(a.as_bytes(), c.as_bytes());
    }

    #[test]
    fn subkeys_are_domain_separated() {
        let master = MasterKey::from_bytes([3u8; KEY_LEN]);
        let keys = derive_subkeys(&master, b"vault-salt").unwrap();
        assert_ne!(keys.db(), keys.hot());
        assert_ne!(keys.hot(), keys.cold());
        assert_ne!(keys.cold(), keys.mail());
        assert_ne!(keys.db(), keys.mail());
    }

    #[test]
    fn seal_roundtrip_and_tamper_detection() {
        let key = [9u8; KEY_LEN];
        let sealed = seal(&key, b"hot-graph-v1", b"top secret").unwrap();
        assert_eq!(open(&key, b"hot-graph-v1", &sealed).unwrap(), b"top secret");

        // AAD 不匹配必须失败
        assert!(open(&key, b"other-context", &sealed).is_err());

        // 任意一位篡改必须失败
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open(&key, b"hot-graph-v1", &tampered).is_err());

        // 错误密钥必须失败
        let wrong = [10u8; KEY_LEN];
        assert!(open(&wrong, b"hot-graph-v1", &sealed).is_err());
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn debug_never_leaks_key_material() {
        let master = MasterKey::from_bytes([1u8; KEY_LEN]);
        let rendered = format!("{master:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("1"));
    }
}
