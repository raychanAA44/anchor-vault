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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// CH-14 规定的最低强度：64 MiB / 3 次迭代 / 并行度 ≤ 4。
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

pub const HKDF_DOMAIN_DB: &[u8] = b"anchor-vault/sqlcipher/v1";
const HKDF_DOMAIN_HOT: &[u8] = b"anchor-vault/hot-graph/v1";
const HKDF_DOMAIN_COLD: &[u8] = b"anchor-vault/cold-blob/v1";
const HKDF_DOMAIN_MAIL: &[u8] = b"anchor-vault/mail-credential/v1";
pub const HKDF_DOMAIN_PWD_HMAC: &[u8] = b"anchor-vault/password-hmac/v1";
pub const HKDF_DOMAIN_SYNC: &[u8] = b"anchor-vault/sync-delta/v1";
pub const HKDF_DOMAIN_BACKUP: &[u8] = b"anchor-vault/avbackup/v1";
pub const HKDF_DOMAIN_AUTOFILL: &[u8] = b"av.v1.autofill";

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

    /// 从不定长明文字节构造主密钥；长度不符一律拒绝，避免截断/填充歧义。
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidPayload);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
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

/// 五域隔离子密钥。数据库与热块/冷块/邮件凭证/密码 HMAC 互不复用。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SubKeys {
    db: [u8; KEY_LEN],
    hot: [u8; KEY_LEN],
    cold: [u8; KEY_LEN],
    mail: [u8; KEY_LEN],
    pwd_hmac: [u8; KEY_LEN],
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
    pub fn pwd_hmac(&self) -> &[u8; KEY_LEN] {
        &self.pwd_hmac
    }
}

/// 密码抗撞库指纹专用 HMAC 子密钥；`Debug` 与序列化一律不暴露原始字节。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PwdHmacKey([u8; KEY_LEN]);

impl PwdHmacKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for PwdHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PwdHmacKey(<redacted>)")
    }
}

/// 邮箱凭据内层 AEAD 子密钥（`HKDF_DOMAIN_MAIL`）；离开作用域自动清零。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MailCredentialKey([u8; KEY_LEN]);

impl MailCredentialKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for MailCredentialKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailCredentialKey(<redacted>)")
    }
}

pub const MAIL_CRED_FORMAT_V0_LEGACY: u32 = 0;
pub const MAIL_CRED_FORMAT_V1_AEAD: u32 = 1;
const MAIL_CRED_V1_MAGIC: &[u8; 8] = b"AVMAIL1\0";

fn mail_credential_aad(
    channel_id: &str,
    protocol: &str,
    purpose: &str,
) -> Result<Vec<u8>, CryptoError> {
    if channel_id.trim().is_empty() || protocol.trim().is_empty() || purpose.trim().is_empty() {
        return Err(CryptoError::InvalidParams(
            "mail_credential AAD 绑定的 channel_id / protocol / purpose 不得为空".to_string(),
        ));
    }
    let mut aad = Vec::with_capacity(28 + channel_id.len() + protocol.len() + purpose.len());
    aad.extend_from_slice(b"av-mail-cred-v1\0");
    for part in [channel_id, protocol, purpose] {
        aad.extend_from_slice(&(part.len() as u32).to_le_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    Ok(aad)
}

/// 使用 `MailCredentialKey`（HKDF_DOMAIN_MAIL）对邮箱凭据进行内层 XChaCha20-Poly1305 封装，
/// AAD 强绑定 `(channel_id, protocol, purpose)` 防止密料冷块跨通道/跨协议重绑。
pub fn seal_mail_credential_v1(
    key: &MailCredentialKey,
    channel_id: &str,
    protocol: &str,
    purpose: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = mail_credential_aad(channel_id, protocol, purpose)?;
    let inner = seal(key.as_bytes(), &aad, plaintext)?;
    let mut out = Vec::with_capacity(MAIL_CRED_V1_MAGIC.len() + inner.len());
    out.extend_from_slice(MAIL_CRED_V1_MAGIC);
    out.extend_from_slice(&inner);
    Ok(out)
}

/// 解封 `cred_format_version == 1` 的邮箱凭据冷块负载。
pub fn open_mail_credential_v1(
    key: &MailCredentialKey,
    channel_id: &str,
    protocol: &str,
    purpose: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < MAIL_CRED_V1_MAGIC.len() + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidPayload);
    }
    if &sealed[..MAIL_CRED_V1_MAGIC.len()] != MAIL_CRED_V1_MAGIC {
        return Err(CryptoError::InvalidPayload);
    }
    let aad = mail_credential_aad(channel_id, protocol, purpose)?;
    let plaintext = open(key.as_bytes(), &aad, &sealed[MAIL_CRED_V1_MAGIC.len()..])?;
    Ok(Zeroizing::new(plaintext))
}

/// 按 `mail_channels.cred_format_version` 分流解封邮箱凭据：
/// * `0`：Phase 2A 旧冷块明文兼容；
/// * `1`：`MailCredentialKey` + AAD 强绑定内层 AEAD；
/// * 其余：硬拒绝。
pub fn open_mail_credential_by_format(
    key: &MailCredentialKey,
    cred_format_version: u32,
    channel_id: &str,
    protocol: &str,
    purpose: &str,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    match cred_format_version {
        MAIL_CRED_FORMAT_V0_LEGACY => Ok(Zeroizing::new(payload.to_vec())),
        MAIL_CRED_FORMAT_V1_AEAD => {
            open_mail_credential_v1(key, channel_id, protocol, purpose, payload)
        }
        _ => Err(CryptoError::InvalidPayload),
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
        pwd_hmac: [0u8; KEY_LEN],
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
        hkdf.expand(HKDF_DOMAIN_PWD_HMAC, &mut keys.pwd_hmac)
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

/// 使用调用方显式提供的 XNonce 封装：返回 `ciphertext || tag`（**不含 nonce**）。
///
/// `vault.envelope` 需要把 nonce 作为不可变头部字段单独持久化，并纳入 AAD，
/// 因此不能复用 `seal` 的 `nonce || ciphertext` 布局。
pub fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)
}

/// 使用显式 XNonce 解封 `ciphertext || tag`。AEAD 失败统一返回 `DecryptFailed`。
pub fn open_with_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < TAG_LEN {
        return Err(CryptoError::InvalidPayload);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::DecryptFailed)?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload { msg: sealed, aad },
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

/// RFC 2104 HMAC-SHA256 的通用切片实现；内部只依赖 `sha2`，不引入额外 crate。
fn hmac_sha256_slices(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut normalized = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        normalized[..32].copy_from_slice(&sha256(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for index in 0..BLOCK_LEN {
        ipad[index] ^= normalized[index];
        opad[index] ^= normalized[index];
    }
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// 对密码原文计算 RFC 2104 HMAC-SHA256；密钥固定为 32 字节 `password-hmac/v1` 子密钥。
pub fn hmac_sha256(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, data)
}

pub fn hmac_sha256_hex(key: &[u8; KEY_LEN], data: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, data))
}

/// 口令强度等级（与 IPC `PassphraseStrengthLevel` 一一映射）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseLevel {
    Weak,
    Medium,
    Strong,
    VeryStrong,
}

/// 口令强度评估结果（纯内存，不落盘、不打印原文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseAssessment {
    pub level: PassphraseLevel,
    pub score: u8,
    pub length: usize,
    pub char_classes: u8,
    pub meets_minimum: bool,
    pub warnings: Vec<String>,
}

/// P1B 硬门槛：长度 ≥ 12 且字符类别 ≥ 3，且不得是常见弱口令/单字符重复。
pub const MIN_PASSPHRASE_CHARS: usize = 12;
pub const MIN_PASSPHRASE_CLASSES: u8 = 3;

const COMMON_WEAK_WORDS: &[&str] = &[
    "password",
    "passwd",
    "qwerty",
    "qwertyuiop",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "letmein",
    "admin",
    "administrator",
    "abc123",
    "iloveyou",
    "welcome",
    "monkey",
    "dragon",
];

/// 对明文口令做确定性强度评估。调用方负责在返回后立即丢弃原始口令。
pub fn assess_passphrase(passphrase: &str) -> PassphraseAssessment {
    let chars: Vec<char> = passphrase.chars().collect();
    let length = chars.len();
    let has_lower = chars.iter().any(|c| c.is_lowercase());
    let has_upper = chars.iter().any(|c| c.is_uppercase());
    let has_digit = chars.iter().any(|c| c.is_ascii_digit());
    let has_symbol = chars.iter().any(|c| !c.is_alphanumeric());
    let char_classes = [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|hit| *hit)
        .count() as u8;

    let single_repeated = length > 0 && chars.iter().all(|c| *c == chars[0]);
    let normalized: String = passphrase
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|c| c.is_alphanumeric())
        .collect();
    let common_hit = !normalized.is_empty()
        && COMMON_WEAK_WORDS
            .iter()
            .any(|word| normalized == *word || normalized.contains(word));
    let analysis = crate::core::password_strength::evaluate_passphrase(passphrase, &[]);
    let pattern_weak = analysis.is_weak;
    let trivial = single_repeated || common_hit || pattern_weak;

    let meets_minimum =
        length >= MIN_PASSPHRASE_CHARS && char_classes >= MIN_PASSPHRASE_CLASSES && !trivial;

    let mut warnings = Vec::new();
    if length < MIN_PASSPHRASE_CHARS {
        warnings.push(format!("长度至少 {MIN_PASSPHRASE_CHARS} 个字符"));
    }
    if char_classes < MIN_PASSPHRASE_CLASSES {
        warnings.push("至少包含三类字符（小写 / 大写 / 数字 / 符号）".to_string());
    }
    if single_repeated {
        warnings.push("禁止单一字符重复".to_string());
    } else if common_hit {
        warnings.push("疑似常见弱口令".to_string());
    }
    if pattern_weak || !analysis.patterns.is_empty() {
        for warning in analysis.warnings_zh() {
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
    }

    let mut score: i32 = (length as i32 * 4).min(56) + i32::from(char_classes) * 9;
    if length >= 16 {
        score += 4;
    }
    if trivial {
        score = score.min(20);
    }
    if length < MIN_PASSPHRASE_CHARS {
        score = score.min(40);
    }
    if pattern_weak || !analysis.patterns.is_empty() {
        score = score.min(i32::from(analysis.score) * 20);
    }
    let score = score.clamp(0, 100) as u8;

    let level = if !meets_minimum {
        PassphraseLevel::Weak
    } else if length >= 24 && char_classes == 4 {
        PassphraseLevel::VeryStrong
    } else if length >= 16 {
        PassphraseLevel::Strong
    } else {
        PassphraseLevel::Medium
    };

    PassphraseAssessment {
        level,
        score,
        length,
        char_classes,
        meets_minimum,
        warnings,
    }
}

/// v1/v2 主密钥对：`db_key` 直接作为 SQLCipher 密钥，`cold_root_key` 作为冷块、
/// 热块、邮件凭据与同步/备份等子密钥的 HKDF 根。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultMasterKeys {
    pub db_key: Zeroizing<[u8; KEY_LEN]>,
    pub cold_root_key: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for VaultMasterKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultMasterKeys(<redacted>)")
    }
}

fn derive_domain_key(
    root: &[u8; KEY_LEN],
    hkdf_salt: &[u8],
    domain: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(hkdf_salt), root)
        .expand(domain, &mut out[..])
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

impl VaultMasterKeys {
    pub fn from_parts(db_key: [u8; KEY_LEN], cold_root_key: [u8; KEY_LEN]) -> Self {
        Self {
            db_key: Zeroizing::new(db_key),
            cold_root_key: Zeroizing::new(cold_root_key),
        }
    }

    /// v1 兼容映射：`db_key = HKDF(RootKey, DB)`，`cold_root_key = RootKey`。
    pub fn from_v1_root_key(
        root_key: &MasterKey,
        hkdf_salt: &[u8],
    ) -> Result<Self, CryptoError> {
        let mut db_key = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(Some(hkdf_salt), root_key.as_bytes())
            .expand(HKDF_DOMAIN_DB, &mut db_key[..])
            .map_err(|_| CryptoError::KdfFailed)?;
        Ok(Self::from_parts(*db_key, *root_key.as_bytes()))
    }

    /// 使用 `cold_root_key` 派生热块/冷块/邮件/密码 HMAC 子密钥，并把
    /// `db` 显式替换为 `db_key`。对 v1 RootKey 而言与
    /// `derive_subkeys(root_key, hkdf_salt)` 五域字节完全一致。
    pub fn derive_subkeys(&self, hkdf_salt: &[u8]) -> Result<SubKeys, CryptoError> {
        let mut keys = derive_subkeys(&MasterKey::from_bytes(*self.cold_root_key), hkdf_salt)?;
        keys.db.copy_from_slice(&self.db_key[..]);
        Ok(keys)
    }

    pub fn derive_sync_key(
        &self,
        hkdf_salt: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        derive_domain_key(&self.cold_root_key, hkdf_salt, HKDF_DOMAIN_SYNC)
    }

    pub fn derive_backup_key(
        &self,
        hkdf_salt: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        derive_domain_key(&self.cold_root_key, hkdf_salt, HKDF_DOMAIN_BACKUP)
    }

    pub fn derive_autofill_key(
        &self,
        hkdf_salt: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        derive_domain_key(&self.cold_root_key, hkdf_salt, HKDF_DOMAIN_AUTOFILL)
    }

    /// 编码为 `DbKey(32B) || ColdRootKey(32B)`，供信封 v2 双槽共同包裹。
    pub fn encode_pair_bytes(&self) -> Zeroizing<[u8; KEY_LEN * 2]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN * 2]);
        out[..KEY_LEN].copy_from_slice(&self.db_key[..]);
        out[KEY_LEN..].copy_from_slice(&self.cold_root_key[..]);
        out
    }

    pub fn decode_pair_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN * 2 {
            return Err(CryptoError::InvalidPayload);
        }
        let mut db_key = Zeroizing::new([0u8; KEY_LEN]);
        db_key.copy_from_slice(&bytes[..KEY_LEN]);
        let mut cold_root_key = Zeroizing::new([0u8; KEY_LEN]);
        cold_root_key.copy_from_slice(&bytes[KEY_LEN..]);
        Ok(Self {
            db_key,
            cold_root_key,
        })
    }
}

/// 纯 Rust Scrypt 派生（log_n=15, N=32768, r=8, p=1, len=32），用于移动胶囊口令。
pub fn derive_capsule_scrypt_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = scrypt::Params::new(15, 8, 1, KEY_LEN)
        .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut out[..])
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_root_key_mapping_preserves_all_subkeys() {
        let root = MasterKey::from_bytes([0x5a; KEY_LEN]);
        let salt = [0x17u8; SALT_LEN];
        let legacy = derive_subkeys(&root, &salt).unwrap();
        let master = VaultMasterKeys::from_v1_root_key(&root, &salt).unwrap();
        let mapped = master.derive_subkeys(&salt).unwrap();

        assert_eq!(mapped.db(), legacy.db());
        assert_eq!(mapped.hot(), legacy.hot());
        assert_eq!(mapped.cold(), legacy.cold());
        assert_eq!(mapped.mail(), legacy.mail());
        assert_eq!(mapped.pwd_hmac(), legacy.pwd_hmac());
        assert_eq!(&master.db_key[..], &legacy.db()[..]);
        assert_eq!(&master.cold_root_key[..], &root.as_bytes()[..]);
    }

    #[test]
    fn sync_and_backup_domains_are_isolated() {
        let master = VaultMasterKeys::from_parts([1u8; KEY_LEN], [2u8; KEY_LEN]);
        let salt = [9u8; SALT_LEN];
        let sync = master.derive_sync_key(&salt).unwrap();
        let backup = master.derive_backup_key(&salt).unwrap();
        let subkeys = master.derive_subkeys(&salt).unwrap();

        assert_ne!(&sync[..], &backup[..]);
        assert_ne!(&sync[..], &subkeys.cold()[..]);
        assert_ne!(&backup[..], &subkeys.cold()[..]);
    }

    #[test]
    fn autofill_domain_is_isolated_and_deterministic() {
        let master = VaultMasterKeys::from_parts([0x11u8; KEY_LEN], [0x22u8; KEY_LEN]);
        let salt = [0x33u8; SALT_LEN];
        let autofill_a = master.derive_autofill_key(&salt).unwrap();
        let autofill_b = master.derive_autofill_key(&salt).unwrap();
        assert_eq!(&autofill_a[..], &autofill_b[..]);

        let sync = master.derive_sync_key(&salt).unwrap();
        let backup = master.derive_backup_key(&salt).unwrap();
        let subkeys = master.derive_subkeys(&salt).unwrap();

        assert_ne!(&autofill_a[..], &sync[..]);
        assert_ne!(&autofill_a[..], &backup[..]);
        assert_ne!(&autofill_a[..], &subkeys.db()[..]);
        assert_ne!(&autofill_a[..], &subkeys.hot()[..]);
        assert_ne!(&autofill_a[..], &subkeys.cold()[..]);
        assert_ne!(&autofill_a[..], &subkeys.mail()[..]);
        assert_ne!(&autofill_a[..], &subkeys.pwd_hmac()[..]);

        let other_salt = [0x34u8; SALT_LEN];
        assert_ne!(&autofill_a[..], &master.derive_autofill_key(&other_salt).unwrap()[..]);
    }

    #[test]
    fn scrypt_key_is_deterministic_and_bound() {
        let salt = [0x33u8; SALT_LEN];
        let first = derive_capsule_scrypt_key("correct horse battery staple", &salt).unwrap();
        let second = derive_capsule_scrypt_key("correct horse battery staple", &salt).unwrap();
        assert_eq!(&first[..], &second[..]);

        let other_pass = derive_capsule_scrypt_key("Correct horse battery staple", &salt).unwrap();
        assert_ne!(&first[..], &other_pass[..]);
        let other_salt = derive_capsule_scrypt_key(
            "correct horse battery staple",
            &[0x34u8; SALT_LEN],
        )
        .unwrap();
        assert_ne!(&first[..], &other_salt[..]);
    }

    #[test]
    fn pair_bytes_roundtrip_and_length_guard() {
        let master = VaultMasterKeys::from_parts([7u8; KEY_LEN], [8u8; KEY_LEN]);
        let encoded = master.encode_pair_bytes();
        assert_eq!(encoded.len(), KEY_LEN * 2);
        let decoded = VaultMasterKeys::decode_pair_bytes(&encoded[..]).unwrap();
        assert_eq!(&decoded.db_key[..], &master.db_key[..]);
        assert_eq!(&decoded.cold_root_key[..], &master.cold_root_key[..]);
        assert!(VaultMasterKeys::decode_pair_bytes(&encoded[..KEY_LEN]).is_err());
        assert!(VaultMasterKeys::decode_pair_bytes(&[0u8; KEY_LEN * 2 + 1]).is_err());
    }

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
        assert_ne!(keys.pwd_hmac(), keys.db());
        assert_ne!(keys.pwd_hmac(), keys.hot());
        assert_ne!(keys.pwd_hmac(), keys.cold());
        assert_ne!(keys.pwd_hmac(), keys.mail());

        // HKDF 域必须显式隔离：同一主密钥从不同域导出的字节不得复用。
        let mut manual = [0u8; KEY_LEN];
        Hkdf::<Sha256>::new(Some(b"vault-salt"), master.as_bytes())
            .expand(HKDF_DOMAIN_PWD_HMAC, &mut manual)
            .unwrap();
        assert_eq!(keys.pwd_hmac(), &manual);
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2_and_is_key_sensitive() {
        // RFC 4231 Test Case 2。
        assert_eq!(
            hex_encode(&hmac_sha256_slices(
                b"Jefe",
                b"what do ya want for nothing?"
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key = [42u8; KEY_LEN];
        let first = hmac_sha256(&key, b"correct horse battery staple");
        let second = hmac_sha256(&key, b"correct horse battery staple");
        assert_eq!(first, second, "HMAC 必须确定性可复现");

        let other_key = [43u8; KEY_LEN];
        assert_ne!(first, hmac_sha256(&other_key, b"correct horse battery staple"));
        assert_ne!(first, hmac_sha256(&key, b"correct horse battery stapl3"));
        assert_eq!(hmac_sha256_hex(&key, b"abc").len(), 64);
    }

    #[test]
    fn pwd_hmac_key_debug_is_redacted() {
        let key = PwdHmacKey::from_bytes([7u8; KEY_LEN]);
        assert_eq!(key.as_bytes(), &[7u8; KEY_LEN]);
        let rendered = format!("{key:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains('7'));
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

    #[test]
    fn mail_credential_key_debug_is_redacted() {
        let key = MailCredentialKey::from_bytes([9u8; KEY_LEN]);
        let rendered = format!("{key:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains('9'));
    }

    #[test]
    fn mail_credential_v1_roundtrip_tamper_aad_and_v0_compat() {
        let master = MasterKey::from_bytes([5u8; KEY_LEN]);
        let subkeys = derive_subkeys(&master, b"mail-salt").unwrap();
        let mail_key = MailCredentialKey::from_bytes(*subkeys.mail());
        let wrong_key = MailCredentialKey::from_bytes(*subkeys.cold());
        let secret = b"{\"refresh_token\":\"rt_live_secret\"}";

        let sealed_a = seal_mail_credential_v1(
            &mail_key,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            secret,
        )
        .unwrap();
        let sealed_b = seal_mail_credential_v1(
            &mail_key,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            secret,
        )
        .unwrap();
        assert_ne!(sealed_a, sealed_b, "每次封装必须使用随机 24B nonce");

        let opened = open_mail_credential_v1(
            &mail_key,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            &sealed_a,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), secret);

        // 篡改密文 / 魔数 / 错误密钥均须拒绝。
        let mut tampered = sealed_a.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open_mail_credential_v1(
            &mail_key,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            &tampered,
        )
        .is_err());
        assert!(open_mail_credential_v1(
            &wrong_key,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            &sealed_a,
        )
        .is_err());

        // 换绑 channel_id / protocol / purpose AAD 必须拒绝。
        assert!(open_mail_credential_v1(
            &mail_key,
            "mch_002",
            "gmail_oauth2",
            "oauth_tokens",
            &sealed_a,
        )
        .is_err());
        assert!(open_mail_credential_v1(
            &mail_key,
            "mch_001",
            "outlook_oauth2",
            "oauth_tokens",
            &sealed_a,
        )
        .is_err());
        assert!(open_mail_credential_v1(
            &mail_key,
            "mch_001",
            "gmail_oauth2",
            "worker_bearer",
            &sealed_a,
        )
        .is_err());

        // 长度前缀防拼接边界碰撞："ab"+"c" != "a"+"bc"
        let sealed_boundary =
            seal_mail_credential_v1(&mail_key, "ab", "c", "purpose", secret).unwrap();
        assert!(
            open_mail_credential_v1(&mail_key, "a", "bc", "purpose", &sealed_boundary).is_err()
        );

        // 格式分流：v0 兼容读取 Phase 2A 旧冷块；v1 绝不接受裸负载；未知版本拒绝。
        assert_eq!(
            open_mail_credential_by_format(
                &mail_key,
                MAIL_CRED_FORMAT_V0_LEGACY,
                "mch_legacy",
                "imap_readonly",
                "imap_password",
                b"legacy-app-password",
            )
            .unwrap()
            .as_slice(),
            b"legacy-app-password"
        );
        assert!(open_mail_credential_by_format(
            &mail_key,
            MAIL_CRED_FORMAT_V1_AEAD,
            "mch_legacy",
            "imap_readonly",
            "imap_password",
            b"legacy-app-password",
        )
        .is_err());
        assert!(open_mail_credential_by_format(
            &mail_key,
            2,
            "mch_001",
            "gmail_oauth2",
            "oauth_tokens",
            &sealed_a,
        )
        .is_err());
    }
}
