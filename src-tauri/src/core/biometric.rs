//! Anchor Vault · PC 硬件生物识别解锁与高敏二次核验（Windows Hello Passport KSP）。
//!
//! 安全红线（v2 硬绑定）：
//! 1. 严禁裸 DPAPI 存明文 DEK；严禁回退到无用户存在保护的旧 v1 裸 TPM RSA 静默解封。
//! 2. v2 槽位通过 OS 内核级 `Windows.Security.Credentials.KeyCredentialManager`
//!    （Microsoft Passport KSP）创建不可导出硬件密钥。绑定/解封均由
//!    `RequestSignAsync(challenge)` 触发内核级 Windows Hello 用户存在校验：
//!    `HKDF-SHA256(ikm = sig, salt = unwrap_salt, info = kdf_domain|vault_id|generation)`
//!    派生 `UnwrapKey`，再用 XChaCha20-Poly1305（AAD 绑定 vault_id/generation/v2）
//!    封装随机 32 字节 `BioKEK`，最后以 `BioKEK` 封装 `db_key || cold_root_key`。
//!    Passport KSP 默认 RSA-2048 PKCS#1 v1.5 + SHA-256 为确定性签名，同 challenge
//!    恒定产出同签名，用于 `sig_sha256_b64` 一致性门禁。
//! 3. 严禁引入 `tokio`；WinRT 异步调用统一使用既有 `windows-future` `.join()`。
//! 4. 主口令/密钥轮换推进 `generation` 后旧槽立即失效；旧 v1 槽位按安全策略废弃并清理旧键。
//! 5. 状态枚举与错误码严格冻结，绝不向前端暴露原始 Win32/HRESULT 栈信息。

use std::fs;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::crypto::{self, VaultMasterKeys, KEY_LEN, NONCE_LEN};
use crate::core::storage::envelope::{self, VaultEnvelope};
use crate::ipc::{BiometricStatus, BiometricStatusDto, IpcError, IpcErrorCode};

pub const BIO_SLOT_FILENAME: &str = "vault.bio_slot.json";
/// 旧 v1 裸 TPM RSA 槽位使用的 CNG 存储提供程序（仅用于 best-effort 清理遗留键）。
pub const TPM_KSP_PROVIDER_NAME: &str = "Microsoft Platform Crypto Provider";
/// v2 Windows Hello Passport KSP 绑定标识。
pub const PASSPORT_KSP_PROVIDER_NAME: &str = "windows_hello_passport_ksp";
/// v2 HKDF 域隔离前缀。
pub const PASSPORT_KDF_DOMAIN_V2: &str = "anchor-vault:bio-passport-unwrap:v2";
/// 非 Windows 平台诚实降级 provider 标识（Wave R6 macOS LAContext 预留扩展点）。
pub const UNSUPPORTED_PLATFORM_PROVIDER: &str = "unsupported_platform";

const BIO_SLOT_VERSION: u32 = 2;
const LEGACY_BIO_SLOT_VERSION: u32 = 1;
const PASSPORT_CHALLENGE_LEN: usize = 32;
const PASSPORT_SALT_LEN: usize = 32;
const SIG_SHA256_LEN: usize = 32;
/// Passport KSP RSA-2048 PKCS#1 v1.5 SHA-256 确定性签名最小长度（拒绝随机化 ECDSA 短签名）。
const MIN_HARDWARE_SIG_LEN: usize = 256;
const MAX_HARDWARE_SIG_LEN: usize = 1024;
const AEAD_TAG_LEN: usize = 16;

/// 冻结的生物识别业务错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricErrorCode {
    UserCancelled,
    LockedOut,
    SlotInvalidated,
    HardwareUnavailable,
}

impl BiometricErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserCancelled => "user_cancelled",
            Self::LockedOut => "locked_out",
            Self::SlotInvalidated => "slot_invalidated",
            Self::HardwareUnavailable => "hardware_unavailable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BiometricError {
    pub code: BiometricErrorCode,
    pub message: String,
}

impl BiometricError {
    pub fn new(code: BiometricErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn into_ipc_error(self) -> IpcError {
        let ipc_code = match self.code {
            BiometricErrorCode::UserCancelled => IpcErrorCode::ValidationFailed,
            BiometricErrorCode::LockedOut => IpcErrorCode::CryptoLocked,
            BiometricErrorCode::SlotInvalidated => IpcErrorCode::CryptoLocked,
            BiometricErrorCode::HardwareUnavailable => IpcErrorCode::NotImplemented,
        };
        IpcError {
            code: ipc_code,
            message: self.message,
            detail: Some(self.code.as_str().to_string()),
        }
    }
}

fn slot_invalid(message: impl Into<String>) -> BiometricError {
    BiometricError::new(BiometricErrorCode::SlotInvalidated, message)
}

/// 磁盘持久化生物识别硬件槽 v2（无明文密钥，绑定 vault_id + generation + 硬件签名）。
/// `Option` 字段带 serde default 以向前反序列化旧 v1 槽位并在解封时 Fail-Closed 拒绝。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiometricSlotFile {
    pub version: u32,
    pub vault_id: String,
    pub generation: u64,
    pub key_name: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwrap_salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_kek_nonce_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_kek_ct_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_sha256_b64: Option<String>,
    /// v1 遗留字段：仅用于识别旧槽位并 Fail-Closed 拒绝，v2 永不写入。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_kek_b64: Option<String>,
    #[serde(default)]
    pub nonce_b64: String,
    #[serde(default)]
    pub wrapped_keys_b64: String,
    pub created_at_ms: i64,
}

impl std::fmt::Debug for BiometricSlotFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BiometricSlotFile")
            .field("version", &self.version)
            .field("vault_id", &self.vault_id)
            .field("generation", &self.generation)
            .field("key_name", &self.key_name)
            .field("provider", &self.provider)
            .field("kdf_domain", &self.kdf_domain)
            .field("sealed_kek_ct_b64", &"<redacted>")
            .field("wrapped_keys_b64", &"<redacted>")
            .finish()
    }
}

/// 硬件签名驱动的生物识别硬绑定原语（Windows 走 Passport KSP，测试期可注入 Mock）。
pub trait BiometricBackend: Send + Sync {
    fn check_hardware_ready(&self) -> Result<(), BiometricError>;
    /// 创建绑定当前 OS 用户与硬件（TPM/Passport KSP）的不可导出密钥。
    fn create_hardware_bound_key(&self, key_name: &str) -> Result<(), BiometricError>;
    /// 经内核级用户存在校验对 challenge 签名；用户取消/失败/静默进程均无法取得签名。
    fn sign_with_user_presence(
        &self,
        key_name: &str,
        challenge: &[u8],
        hwnd: Option<isize>,
        reason: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BiometricError>;
    /// 高敏二次人类核验（OS Windows Hello 窗口绑定主窗 HWND，不返回秘密）。
    fn verify_user_presence(&self, hwnd: Option<isize>, reason: &str) -> Result<(), BiometricError>;
    fn delete_key(&self, key_name: &str);
    fn provider_name(&self) -> &'static str;
}

pub fn bio_slot_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BIO_SLOT_FILENAME)
}

pub fn derive_slot_vault_id(envelope: &VaultEnvelope) -> String {
    if let Some(id) = envelope.vault_id.as_deref() {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"anchor-vault/bio-slot-id/v1:");
    hasher.update(envelope.hkdf_salt_b64.as_bytes());
    let digest = hasher.finalize();
    crypto::hex_encode(&digest[..16])
}

/// 硬件密钥名沿用既有派生域名：v2 Passport KSP 与旧 v1 TPM 持久化键共用标识，
/// 以便禁用/重绑时按同一 key_name 清理遗留 TPM 键。
pub fn derive_tpm_key_name(vault_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"anchor-vault/tpm-key/v1:");
    hasher.update(vault_id.as_bytes());
    let digest = hasher.finalize();
    format!("AnchorVault.BioSlot.{}", crypto::hex_encode(&digest[..8]))
}

fn sealed_kek_aad(vault_id: &str, generation: u64) -> Vec<u8> {
    format!("anchor-vault:bio-passport-seal-kek:v2|{vault_id}|{generation}").into_bytes()
}

fn wrapped_keys_aad(vault_id: &str, generation: u64) -> Vec<u8> {
    format!("anchor-vault:bio-slot-wrap-keys:v2|{vault_id}|{generation}").into_bytes()
}

pub fn load_bio_slot(data_dir: &Path) -> Option<BiometricSlotFile> {
    let path = bio_slot_path(data_dir);
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn remove_bio_slot_file(data_dir: &Path) {
    let _ = fs::remove_file(bio_slot_path(data_dir));
}

fn save_bio_slot_atomic(data_dir: &Path, slot: &BiometricSlotFile) -> Result<(), IpcError> {
    let path = bio_slot_path(data_dir);
    let tmp = data_dir.join(format!("{BIO_SLOT_FILENAME}.tmp"));
    let json = serde_json::to_vec_pretty(slot)
        .map_err(|e| IpcError::storage(format!("序列化生物识别槽失败: {e}")))?;
    fs::write(&tmp, &json)
        .map_err(|e| IpcError::storage(format!("写入生物识别槽临时文件失败: {e}")))?;
    #[cfg(windows)]
    {
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
    }
    fs::rename(&tmp, &path)
        .map_err(|e| IpcError::storage(format!("提交生物识别槽文件失败: {e}")))?;
    Ok(())
}

fn slot_structurally_v2(slot: &BiometricSlotFile) -> bool {
    slot.version == BIO_SLOT_VERSION
        && slot.provider == PASSPORT_KSP_PROVIDER_NAME
        && slot.kdf_domain.as_deref() == Some(PASSPORT_KDF_DOMAIN_V2)
        && slot.challenge_b64.is_some()
        && slot.unwrap_salt_b64.is_some()
        && slot.sealed_kek_nonce_b64.is_some()
        && slot.sealed_kek_ct_b64.is_some()
        && slot.sig_sha256_b64.is_some()
        && !slot.nonce_b64.is_empty()
        && !slot.wrapped_keys_b64.is_empty()
}

/// 确定性签名门禁：Passport KSP 默认 RSA-2048 PKCS#1 v1.5 SHA-256 为确定性签名
/// （同 challenge 恒定同签名），拒绝空签名、短签名（如随机化 ECDSA）与退化等值字节。
fn validate_hardware_signature(sig: &[u8]) -> Result<(), BiometricError> {
    if !(MIN_HARDWARE_SIG_LEN..=MAX_HARDWARE_SIG_LEN).contains(&sig.len())
        || sig.iter().all(|b| *b == sig[0])
    {
        return Err(BiometricError::new(
            BiometricErrorCode::HardwareUnavailable,
            "Windows Hello Passport 硬件签名不满足确定性 RSA-2048 契约，已拒绝绑定/解封",
        ));
    }
    Ok(())
}

fn derive_passport_unwrap_key(
    sig: &[u8],
    salt: &[u8; PASSPORT_SALT_LEN],
    vault_id: &str,
    generation: u64,
    kdf_domain: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, BiometricError> {
    if kdf_domain != PASSPORT_KDF_DOMAIN_V2 {
        return Err(slot_invalid("生物识别槽 KDF 域标识非法，已拒绝解封"));
    }
    let info = format!("{kdf_domain}|{vault_id}|{generation}");
    let hk = Hkdf::<Sha256>::new(Some(salt), sig);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info.as_bytes(), out.as_mut())
        .map_err(|_| slot_invalid("Windows Hello 硬件解封密钥派生失败"))?;
    Ok(out)
}

fn decode_b64_field(value: Option<&str>, label: &str) -> Result<Vec<u8>, BiometricError> {
    let text = value
        .filter(|s| !s.is_empty())
        .ok_or_else(|| slot_invalid(format!("生物识别槽缺少必要字段 {label}")))?;
    envelope::base64_decode(text)
        .map_err(|_| slot_invalid(format!("生物识别槽字段 {label} Base64 损坏")))
}

fn decode_fixed_b64(
    value: Option<&str>,
    expected_len: usize,
    label: &str,
) -> Result<Vec<u8>, BiometricError> {
    let bytes = decode_b64_field(value, label)?;
    if bytes.len() != expected_len {
        return Err(slot_invalid(format!(
            "生物识别槽字段 {label} 长度非法（期望 {expected_len} 字节）"
        )));
    }
    Ok(bytes)
}

/// 只读探测当前金库的生物识别状态（不弹窗、不运行 Argon2id、不开库）。
pub fn probe_biometric_status(
    data_dir: &Path,
    envelope: Option<&VaultEnvelope>,
    backend: &dyn BiometricBackend,
) -> BiometricStatusDto {
    let generation = envelope.map(|e| e.generation).unwrap_or(1);
    if let Err(err) = backend.check_hardware_ready() {
        let provider = backend.provider_name();
        let detail = if provider == UNSUPPORTED_PLATFORM_PROVIDER {
            err.message
        } else {
            err.code.as_str().to_string()
        };
        return BiometricStatusDto {
            status: BiometricStatus::HardwareUnavailable,
            enrolled: false,
            generation,
            provider: provider.to_string(),
            detail: Some(detail),
        };
    }

    let valid_slot = envelope.and_then(|env| {
        let slot = load_bio_slot(data_dir)?;
        let expected_vid = derive_slot_vault_id(env);
        (slot_structurally_v2(&slot)
            && slot.vault_id == expected_vid
            && slot.generation == env.generation)
            .then_some(slot)
    });

    if valid_slot.is_some() {
        BiometricStatusDto {
            status: BiometricStatus::AvailableEnrolled,
            enrolled: true,
            generation,
            provider: backend.provider_name().to_string(),
            detail: None,
        }
    } else {
        BiometricStatusDto {
            status: BiometricStatus::AvailableNotEnrolled,
            enrolled: false,
            generation,
            provider: backend.provider_name().to_string(),
            detail: None,
        }
    }
}

pub fn enroll_biometric_slot_with_backend(
    data_dir: &Path,
    envelope: &VaultEnvelope,
    master_keys: &VaultMasterKeys,
    hwnd: Option<isize>,
    backend: &dyn BiometricBackend,
) -> Result<BiometricStatusDto, IpcError> {
    backend
        .check_hardware_ready()
        .map_err(BiometricError::into_ipc_error)?;
    let vault_id = derive_slot_vault_id(envelope);
    let key_name = derive_tpm_key_name(&vault_id);
    if let Some(existing) = load_bio_slot(data_dir) {
        if existing.version != BIO_SLOT_VERSION {
            // 重新绑定时清理旧 v1 槽位遗留的 TPM 持久化键。
            backend.delete_key(&existing.key_name);
        }
    }
    match enroll_v2_slot(
        data_dir,
        envelope,
        master_keys,
        hwnd,
        backend,
        &vault_id,
        &key_name,
    ) {
        Ok(status) => Ok(status),
        Err(err) => {
            backend.delete_key(&key_name);
            Err(err)
        }
    }
}

fn enroll_v2_slot(
    data_dir: &Path,
    envelope: &VaultEnvelope,
    master_keys: &VaultMasterKeys,
    hwnd: Option<isize>,
    backend: &dyn BiometricBackend,
    vault_id: &str,
    key_name: &str,
) -> Result<BiometricStatusDto, IpcError> {
    backend
        .create_hardware_bound_key(key_name)
        .map_err(BiometricError::into_ipc_error)?;

    let challenge = crypto::random_bytes::<PASSPORT_CHALLENGE_LEN>()
        .map_err(|e| IpcError::storage(format!("生成 Windows Hello 挑战失败: {e}")))?;
    let sig = backend
        .sign_with_user_presence(
            key_name,
            &challenge,
            hwnd,
            "验证身份以启用 Anchor Vault Windows Hello 快速解锁",
        )
        .map_err(BiometricError::into_ipc_error)?;
    validate_hardware_signature(sig.as_slice()).map_err(BiometricError::into_ipc_error)?;
    let sig_digest = Sha256::digest(sig.as_slice());

    let unwrap_salt = crypto::random_bytes::<PASSPORT_SALT_LEN>()
        .map_err(|e| IpcError::storage(format!("生成 Windows Hello 解封盐失败: {e}")))?;
    let unwrap_key = derive_passport_unwrap_key(
        sig.as_slice(),
        &unwrap_salt,
        vault_id,
        envelope.generation,
        PASSPORT_KDF_DOMAIN_V2,
    )
    .map_err(BiometricError::into_ipc_error)?;

    let bio_kek = Zeroizing::new(
        crypto::random_bytes::<KEY_LEN>()
            .map_err(|e| IpcError::storage(format!("生成生物识别封装密钥失败: {e}")))?,
    );

    let sealed_kek_nonce = crypto::random_bytes::<NONCE_LEN>()
        .map_err(|e| IpcError::storage(format!("生成生物识别密封 Nonce 失败: {e}")))?;
    let sealed_kek_aad = sealed_kek_aad(vault_id, envelope.generation);
    let unwrap_cipher = XChaCha20Poly1305::new(unwrap_key.as_slice().into());
    let sealed_kek_ct = unwrap_cipher
        .encrypt(
            XNonce::from_slice(&sealed_kek_nonce),
            Payload {
                msg: bio_kek.as_slice(),
                aad: sealed_kek_aad.as_slice(),
            },
        )
        .map_err(|_| IpcError::storage("Windows Hello BioKEK 密封失败"))?;

    let wrapped_nonce = crypto::random_bytes::<NONCE_LEN>()
        .map_err(|e| IpcError::storage(format!("生成生物识别随机 Nonce 失败: {e}")))?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(KEY_LEN * 2));
    plaintext.extend_from_slice(master_keys.db_key.as_slice());
    plaintext.extend_from_slice(master_keys.cold_root_key.as_slice());
    let wrapped_aad = wrapped_keys_aad(vault_id, envelope.generation);
    let bio_cipher = XChaCha20Poly1305::new(bio_kek.as_slice().into());
    let wrapped_keys = bio_cipher
        .encrypt(
            XNonce::from_slice(&wrapped_nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: wrapped_aad.as_slice(),
            },
        )
        .map_err(|_| IpcError::storage("生物识别密钥槽 AEAD 封装失败"))?;

    let slot = BiometricSlotFile {
        version: BIO_SLOT_VERSION,
        vault_id: vault_id.to_string(),
        generation: envelope.generation,
        key_name: key_name.to_string(),
        provider: PASSPORT_KSP_PROVIDER_NAME.to_string(),
        kdf_domain: Some(PASSPORT_KDF_DOMAIN_V2.to_string()),
        challenge_b64: Some(envelope::base64_encode(&challenge)),
        unwrap_salt_b64: Some(envelope::base64_encode(&unwrap_salt)),
        sealed_kek_nonce_b64: Some(envelope::base64_encode(&sealed_kek_nonce)),
        sealed_kek_ct_b64: Some(envelope::base64_encode(&sealed_kek_ct)),
        sig_sha256_b64: Some(envelope::base64_encode(sig_digest.as_slice())),
        sealed_kek_b64: None,
        nonce_b64: envelope::base64_encode(&wrapped_nonce),
        wrapped_keys_b64: envelope::base64_encode(&wrapped_keys),
        created_at_ms: envelope::now_millis(),
    };
    save_bio_slot_atomic(data_dir, &slot)?;

    Ok(BiometricStatusDto {
        status: BiometricStatus::AvailableEnrolled,
        enrolled: true,
        generation: envelope.generation,
        provider: backend.provider_name().to_string(),
        detail: None,
    })
}

pub fn disable_biometric_slot_with_backend(
    data_dir: &Path,
    envelope: Option<&VaultEnvelope>,
    backend: &dyn BiometricBackend,
) -> BiometricStatusDto {
    if let Some(slot) = load_bio_slot(data_dir) {
        backend.delete_key(&slot.key_name);
    } else if let Some(env) = envelope {
        let vid = derive_slot_vault_id(env);
        backend.delete_key(&derive_tpm_key_name(&vid));
    }
    remove_bio_slot_file(data_dir);
    probe_biometric_status(data_dir, envelope, backend)
}

pub fn unseal_master_keys_with_backend(
    data_dir: &Path,
    envelope: &VaultEnvelope,
    hwnd: Option<isize>,
    backend: &dyn BiometricBackend,
) -> Result<VaultMasterKeys, IpcError> {
    backend
        .check_hardware_ready()
        .map_err(BiometricError::into_ipc_error)?;

    let slot = load_bio_slot(data_dir).ok_or_else(|| {
        BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "本机尚未绑定生物识别快速解锁，请使用主口令解锁后重新启用",
        )
        .into_ipc_error()
    })?;

    if slot.version != BIO_SLOT_VERSION {
        backend.delete_key(&slot.key_name);
        remove_bio_slot_file(data_dir);
        let legacy_tpm = slot.version == LEGACY_BIO_SLOT_VERSION
            || slot.provider == TPM_KSP_PROVIDER_NAME;
        let message = if legacy_tpm {
            "旧版生物识别槽位已按安全策略废弃，请用主口令解锁后重新绑定 Windows Hello"
        } else {
            "生物识别槽位版本不受支持，已自动作废，请用主口令解锁"
        };
        return Err(BiometricError::new(BiometricErrorCode::SlotInvalidated, message).into_ipc_error());
    }

    let expected_vid = derive_slot_vault_id(envelope);
    if slot.vault_id != expected_vid
        || slot.generation != envelope.generation
        || !slot_structurally_v2(&slot)
    {
        backend.delete_key(&slot.key_name);
        remove_bio_slot_file(data_dir);
        return Err(BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            if slot.vault_id != expected_vid || slot.generation != envelope.generation {
                "主口令或金库代际已更新，旧生物识别槽已自动作废，请使用主口令解锁后重新绑定"
            } else {
                "生物识别槽位数据契约非法，已按安全策略作废，请使用主口令解锁"
            },
        )
        .into_ipc_error());
    }

    match unseal_v2_material(&slot, envelope, &expected_vid, hwnd, backend) {
        Ok(keys) => Ok(keys),
        Err(err) => {
            if err.code == BiometricErrorCode::SlotInvalidated {
                remove_bio_slot_file(data_dir);
            }
            Err(err.into_ipc_error())
        }
    }
}

fn unseal_v2_material(
    slot: &BiometricSlotFile,
    envelope: &VaultEnvelope,
    expected_vid: &str,
    hwnd: Option<isize>,
    backend: &dyn BiometricBackend,
) -> Result<VaultMasterKeys, BiometricError> {
    let challenge = decode_fixed_b64(
        slot.challenge_b64.as_deref(),
        PASSPORT_CHALLENGE_LEN,
        "challenge",
    )?;
    let unwrap_salt = decode_fixed_b64(
        slot.unwrap_salt_b64.as_deref(),
        PASSPORT_SALT_LEN,
        "unwrap_salt",
    )?;
    let sealed_kek_nonce = decode_fixed_b64(
        slot.sealed_kek_nonce_b64.as_deref(),
        NONCE_LEN,
        "sealed_kek_nonce",
    )?;
    let sealed_kek_ct = decode_b64_field(slot.sealed_kek_ct_b64.as_deref(), "sealed_kek_ct")?;
    if sealed_kek_ct.len() != KEY_LEN + AEAD_TAG_LEN {
        return Err(slot_invalid("生物识别槽密封密钥密文长度异常"));
    }
    let sig_sha256 = decode_fixed_b64(
        slot.sig_sha256_b64.as_deref(),
        SIG_SHA256_LEN,
        "sig_sha256",
    )?;
    let wrapped_nonce = decode_fixed_b64(Some(slot.nonce_b64.as_str()), NONCE_LEN, "nonce")?;
    let wrapped_keys = decode_b64_field(Some(slot.wrapped_keys_b64.as_str()), "wrapped_keys")?;
    if wrapped_keys.len() != KEY_LEN * 2 + AEAD_TAG_LEN {
        return Err(slot_invalid("生物识别槽主密钥密文长度异常"));
    }

    let sig = backend.sign_with_user_presence(
        &slot.key_name,
        &challenge,
        hwnd,
        "验证身份以解锁 Anchor Vault",
    )?;
    validate_hardware_signature(sig.as_slice())?;
    let sig_digest = Sha256::digest(sig.as_slice());
    if sig_digest.as_slice() != sig_sha256.as_slice() {
        return Err(slot_invalid(
            "Windows Hello 硬件签名与绑定记录不一致，生物识别槽已作废，请使用主口令解锁",
        ));
    }

    let mut salt_arr = [0u8; PASSPORT_SALT_LEN];
    salt_arr.copy_from_slice(&unwrap_salt);
    let unwrap_key = derive_passport_unwrap_key(
        sig.as_slice(),
        &salt_arr,
        expected_vid,
        envelope.generation,
        PASSPORT_KDF_DOMAIN_V2,
    )?;
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&sealed_kek_nonce);
    let unwrap_cipher = XChaCha20Poly1305::new(unwrap_key.as_slice().into());
    let sealed_aad = sealed_kek_aad(expected_vid, envelope.generation);
    let bio_kek_vec = Zeroizing::new(
        unwrap_cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: sealed_kek_ct.as_slice(),
                    aad: sealed_aad.as_slice(),
                },
            )
            .map_err(|_| slot_invalid("生物识别 BioKEK 解封校验失败，生物识别槽已作废"))?,
    );
    if bio_kek_vec.len() != KEY_LEN {
        return Err(slot_invalid("生物识别 BioKEK 长度异常"));
    }
    let mut bio_kek = Zeroizing::new([0u8; KEY_LEN]);
    bio_kek.copy_from_slice(&bio_kek_vec);

    let mut wrapped_nonce_arr = [0u8; NONCE_LEN];
    wrapped_nonce_arr.copy_from_slice(&wrapped_nonce);
    let keys_cipher = XChaCha20Poly1305::new(bio_kek.as_slice().into());
    let keys_aad = wrapped_keys_aad(expected_vid, envelope.generation);
    let plaintext = Zeroizing::new(
        keys_cipher
            .decrypt(
                XNonce::from_slice(&wrapped_nonce_arr),
                Payload {
                    msg: wrapped_keys.as_slice(),
                    aad: keys_aad.as_slice(),
                },
            )
            .map_err(|_| slot_invalid("生物识别槽主密钥解封校验失败，已自动作废"))?,
    );
    if plaintext.len() != KEY_LEN * 2 {
        return Err(slot_invalid("生物识别槽主密钥长度异常"));
    }
    let mut db_key = [0u8; KEY_LEN];
    let mut cold_root_key = [0u8; KEY_LEN];
    db_key.copy_from_slice(&plaintext[..KEY_LEN]);
    cold_root_key.copy_from_slice(&plaintext[KEY_LEN..]);
    Ok(VaultMasterKeys {
        db_key: db_key.into(),
        cold_root_key: cold_root_key.into(),
    })
}

pub fn verify_biometric_consent_with_backend(
    hwnd: Option<isize>,
    reason: Option<&str>,
    backend: &dyn BiometricBackend,
) -> Result<(), IpcError> {
    backend
        .check_hardware_ready()
        .map_err(BiometricError::into_ipc_error)?;
    let msg = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("请验证身份以继续高敏操作（Anchor Vault）");
    backend
        .verify_user_presence(hwnd, msg)
        .map_err(BiometricError::into_ipc_error)
}

#[cfg(windows)]
mod windows_backend {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows::core::{factory, Array, HSTRING, PCWSTR};
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier,
    };
    use windows::Security::Credentials::{
        KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialOperationResult,
        KeyCredentialRetrievalResult, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::Storage::Streams::IBuffer;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::Cryptography::{
        NCryptDeleteKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    use zeroize::Zeroizing;

    use super::{
        BiometricBackend, BiometricError, BiometricErrorCode, PASSPORT_KSP_PROVIDER_NAME,
    };

    pub struct WindowsHelloPassportBackend;

    struct ComGuard(bool);
    impl ComGuard {
        fn init() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            Self(hr.is_ok())
        }
    }
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct NcryptProv(NCRYPT_PROV_HANDLE);
    impl Drop for NcryptProv {
        fn drop(&mut self) {
            if self.0 .0 != 0 {
                let _ = unsafe { NCryptFreeObject(self.0.into()) };
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn hw_unavailable(message: &str) -> BiometricError {
        BiometricError::new(BiometricErrorCode::HardwareUnavailable, message)
    }

    fn map_key_status(status: KeyCredentialStatus) -> Result<(), BiometricError> {
        match status {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled => Err(BiometricError::new(
                BiometricErrorCode::UserCancelled,
                "已取消 Windows Hello 验证",
            )),
            KeyCredentialStatus::SecurityDeviceLocked => Err(BiometricError::new(
                BiometricErrorCode::LockedOut,
                "Windows Hello 验证次数超限或设备已锁定，请改用主口令",
            )),
            KeyCredentialStatus::NotFound => Err(BiometricError::new(
                BiometricErrorCode::SlotInvalidated,
                "未找到对应的 Windows Hello 硬件凭据，请用主口令解锁后重新绑定",
            )),
            KeyCredentialStatus::UserPrefersPassword => Err(BiometricError::new(
                BiometricErrorCode::UserCancelled,
                "用户选择使用密码而非 Windows Hello",
            )),
            _ => Err(hw_unavailable(
                "Windows Hello 硬件认证当前不可用，请改用主口令",
            )),
        }
    }

    fn retrieval_credential(
        result: KeyCredentialRetrievalResult,
    ) -> Result<windows::Security::Credentials::KeyCredential, BiometricError> {
        let status = result
            .Status()
            .map_err(|_| hw_unavailable("无法读取 Windows Hello 凭据状态"))?;
        map_key_status(status)?;
        result
            .Credential()
            .map_err(|_| hw_unavailable("无法取得 Windows Hello 硬件凭据"))
    }

    fn operation_signature(result: KeyCredentialOperationResult) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
        let status = result
            .Status()
            .map_err(|_| hw_unavailable("无法读取 Windows Hello 硬件签名状态"))?;
        map_key_status(status)?;
        let buffer: IBuffer = result
            .Result()
            .map_err(|_| hw_unavailable("无法读取 Windows Hello 硬件签名结果"))?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes)
            .map_err(|_| hw_unavailable("Windows Hello 硬件签名结果不可读取"))?;
        Ok(Zeroizing::new(bytes.as_slice().to_vec()))
    }

    /// 清理旧 v1 裸 TPM RSA 持久化键（best-effort，不携带任何解密能力）。
    fn delete_legacy_tpm_key(key_name: &str) {
        let mut h_prov = NCRYPT_PROV_HANDLE::default();
        let prov_status =
            unsafe { NCryptOpenStorageProvider(&mut h_prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
        if prov_status.is_err() || h_prov.0 == 0 {
            return;
        }
        let prov = NcryptProv(h_prov);
        let wide_name = to_wide(key_name);
        let mut h_key = NCRYPT_KEY_HANDLE::default();
        let open_status = unsafe {
            NCryptOpenKey(
                prov.0,
                &mut h_key,
                PCWSTR(wide_name.as_ptr()),
                Default::default(),
                NCRYPT_FLAGS(0),
            )
        };
        if open_status.is_ok() && h_key.0 != 0 {
            let del_status = unsafe { NCryptDeleteKey(h_key, 0) };
            if del_status.is_err() {
                let _ = unsafe { NCryptFreeObject(h_key.into()) };
            }
        }
    }

    impl BiometricBackend for WindowsHelloPassportBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            let _com = ComGuard::init();
            let op = KeyCredentialManager::IsSupportedAsync()
                .map_err(|_| hw_unavailable("无法查询 Windows Hello（Passport KSP）可用性"))?;
            let supported = op
                .join()
                .map_err(|_| hw_unavailable("Windows Hello（Passport KSP）可用性探测失败"))?;
            if supported {
                Ok(())
            } else {
                Err(hw_unavailable(
                    "本机未启用 Windows Hello 或 Passport KSP 硬件绑定能力",
                ))
            }
        }

        fn create_hardware_bound_key(&self, key_name: &str) -> Result<(), BiometricError> {
            let _com = ComGuard::init();
            // 重绑前 best-effort 清理旧 v1 TPM 持久化键，避免僵尸键。
            delete_legacy_tpm_key(key_name);
            let name = HSTRING::from(key_name);
            let op = KeyCredentialManager::RequestCreateAsync(
                &name,
                KeyCredentialCreationOption::ReplaceExisting,
            )
            .map_err(|_| hw_unavailable("拉起 Windows Hello 硬件凭据创建失败"))?;
            let result = op
                .join()
                .map_err(|_| hw_unavailable("等待 Windows Hello 硬件凭据创建失败"))?;
            let _credential = retrieval_credential(result)?;
            Ok(())
        }

        fn sign_with_user_presence(
            &self,
            key_name: &str,
            challenge: &[u8],
            _hwnd: Option<isize>,
            _reason: &str,
        ) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
            let _com = ComGuard::init();
            if challenge.is_empty() {
                return Err(BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "Windows Hello 挑战为空",
                ));
            }
            let name = HSTRING::from(key_name);
            let open_op = KeyCredentialManager::OpenAsync(&name)
                .map_err(|_| hw_unavailable("打开 Windows Hello 硬件凭据失败"))?;
            let open_result = open_op
                .join()
                .map_err(|_| hw_unavailable("等待 Windows Hello 硬件凭据打开失败"))?;
            let credential = retrieval_credential(open_result)?;
            let challenge_buffer = CryptographicBuffer::CreateFromByteArray(challenge)
                .map_err(|_| hw_unavailable("构建 Windows Hello 挑战缓冲区失败"))?;
            let sign_op = credential
                .RequestSignAsync(&challenge_buffer)
                .map_err(|_| hw_unavailable("无法发起 Windows Hello 硬件签名"))?;
            let sign_result = sign_op
                .join()
                .map_err(|_| hw_unavailable("等待 Windows Hello 硬件签名失败"))?;
            operation_signature(sign_result)
        }

        fn verify_user_presence(
            &self,
            hwnd: Option<isize>,
            message: &str,
        ) -> Result<(), BiometricError> {
            let _com = ComGuard::init();
            let hmsg = HSTRING::from(message);
            let target_hwnd = match hwnd {
                Some(raw) if raw != 0 => HWND(raw as *mut std::ffi::c_void),
                _ => unsafe { GetForegroundWindow() },
            };

            let result = if !target_hwnd.0.is_null() {
                let interop: IUserConsentVerifierInterop =
                    factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(
                        |_| {
                            hw_unavailable("无法初始化 Windows Hello 窗口验证接口")
                        },
                    )?;
                let op = unsafe {
                    interop.RequestVerificationForWindowAsync::<windows_future::IAsyncOperation<UserConsentVerificationResult>>(target_hwnd, &hmsg)
                }
                .map_err(|_| hw_unavailable("拉起 Windows Hello 验证窗口失败"))?;
                op.join()
                    .map_err(|_| hw_unavailable("等待 Windows Hello 验证结果失败"))?
            } else {
                let op = UserConsentVerifier::RequestVerificationAsync(&hmsg)
                    .map_err(|_| hw_unavailable("拉起 Windows Hello 验证失败"))?;
                op.join()
                    .map_err(|_| hw_unavailable("等待 Windows Hello 验证结果失败"))?
            };

            match result {
                UserConsentVerificationResult::Verified => Ok(()),
                UserConsentVerificationResult::Canceled => Err(BiometricError::new(
                    BiometricErrorCode::UserCancelled,
                    "已取消 Windows Hello 验证",
                )),
                UserConsentVerificationResult::RetriesExhausted
                | UserConsentVerificationResult::DisabledByPolicy => Err(BiometricError::new(
                    BiometricErrorCode::LockedOut,
                    "Windows Hello 验证次数超限或已被策略锁定，请改用主口令",
                )),
                _ => Err(hw_unavailable(
                    "Windows Hello 设备当前不可用，请改用主口令",
                )),
            }
        }

        fn delete_key(&self, key_name: &str) {
            let _com = ComGuard::init();
            // 清理 Passport KSP 内核级硬件密钥（best-effort）。
            if let Ok(action) = KeyCredentialManager::DeleteAsync(&HSTRING::from(key_name)) {
                let _ = action.join();
            }
            // 同时尝试清理遗留旧 v1 裸 TPM RSA 键（best-effort），不留僵尸键。
            delete_legacy_tpm_key(key_name);
        }

        fn provider_name(&self) -> &'static str {
            PASSPORT_KSP_PROVIDER_NAME
        }
    }
}

#[cfg(any(not(windows), test))]
mod fallback_backend {
    use zeroize::Zeroizing;

    use super::{
        BiometricBackend, BiometricError, BiometricErrorCode, UNSUPPORTED_PLATFORM_PROVIDER,
    };

    const UNSUPPORTED_MESSAGE: &str = "当前系统暂未接入硬件生物识别，请使用主口令解锁";

    /// 非 Windows 诚实降级后端；Wave R6 macOS 可在此接入 LAContext 硬件绑定实现。
    pub struct UnsupportedBiometricBackend;

    impl BiometricBackend for UnsupportedBiometricBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                UNSUPPORTED_MESSAGE,
            ))
        }

        fn create_hardware_bound_key(&self, _key_name: &str) -> Result<(), BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                UNSUPPORTED_MESSAGE,
            ))
        }

        fn sign_with_user_presence(
            &self,
            _key_name: &str,
            _challenge: &[u8],
            _hwnd: Option<isize>,
            _reason: &str,
        ) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                UNSUPPORTED_MESSAGE,
            ))
        }

        fn verify_user_presence(
            &self,
            _hwnd: Option<isize>,
            _reason: &str,
        ) -> Result<(), BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                UNSUPPORTED_MESSAGE,
            ))
        }

        fn delete_key(&self, _key_name: &str) {}

        fn provider_name(&self) -> &'static str {
            UNSUPPORTED_PLATFORM_PROVIDER
        }
    }
}

pub fn default_biometric_backend() -> &'static dyn BiometricBackend {
    #[cfg(windows)]
    {
        static BACKEND: windows_backend::WindowsHelloPassportBackend =
            windows_backend::WindowsHelloPassportBackend;
        &BACKEND
    }
    #[cfg(not(windows))]
    {
        static BACKEND: fallback_backend::UnsupportedBiometricBackend =
            fallback_backend::UnsupportedBiometricBackend;
        &BACKEND
    }
}

// ---------------------------------------------------------------------------
// 跨平台单实例排他文件锁辅助封装（Windows LockFileEx / Unix flock）
// ---------------------------------------------------------------------------

/// 跨平台文件锁错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileLockError {
    /// 锁已被其他实例/句柄持有。
    Busy(String),
    /// 文件系统或平台能力失败。
    Io(String),
}

impl std::fmt::Display for FileLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileLockError::Busy(message) => write!(f, "文件锁被占用: {message}"),
            FileLockError::Io(message) => write!(f, "文件锁 I/O 失败: {message}"),
        }
    }
}

impl std::error::Error for FileLockError {}

/// 跨平台单实例排他文件锁辅助封装。
/// * Windows：`LockFileEx` + `LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY`；
/// * Unix（含 macOS/Linux）：`flock(fd, LOCK_EX | LOCK_NB)`；
/// 离开作用域自动释放；不存储任何业务秘密，仅用于单实例/单写者互斥。
pub struct CrossPlatformFileLock {
    file: fs::File,
    path: PathBuf,
    locked: bool,
}

impl std::fmt::Debug for CrossPlatformFileLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CrossPlatformFileLock {{ path: {}, locked: {} }}",
            self.path.display(),
            self.locked
        )
    }
}

#[cfg(windows)]
fn lock_file_exclusive(file: &fs::File) -> Result<(), FileLockError> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows::Win32::System::IO::OVERLAPPED;

    let mut overlapped = OVERLAPPED::default();
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `file` 在本调用期间存活且句柄有效；`overlapped` 为栈上零初始化结构。
    let result = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            None,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    result.map_err(|err| FileLockError::Busy(format!("LockFileEx 失败: {err}")))
}

#[cfg(windows)]
fn unlock_file_exclusive(file: &fs::File) {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::UnlockFileEx;
    use windows::Win32::System::IO::OVERLAPPED;

    let mut overlapped = OVERLAPPED::default();
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: 与加锁相同的文件句柄与零初始化 OVERLAPPED；解锁失败不影响 Drop 结束。
    unsafe {
        let _ = UnlockFileEx(handle, None, u32::MAX, u32::MAX, &mut overlapped);
    }
}

#[cfg(unix)]
mod unix_flock {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    pub fn lock_exclusive(file: &File) -> Result<(), std::io::Error> {
        // SAFETY: `file` 在调用期间持有有效 fd；flock 不访问进程内存。
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn unlock(file: &File) {
        // SAFETY: 同上，仅释放当前 fd 上由本进程持有的 flock。
        unsafe {
            let _ = flock(file.as_raw_fd(), LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn lock_file_exclusive(file: &fs::File) -> Result<(), FileLockError> {
    match unix_flock::lock_exclusive(file) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
            Err(FileLockError::Busy(format!("flock 被占用: {err}")))
        }
        Err(err) => Err(FileLockError::Io(format!("flock 失败: {err}"))),
    }
}

#[cfg(unix)]
fn unlock_file_exclusive(file: &fs::File) {
    unix_flock::unlock(file);
}

#[cfg(not(any(windows, unix)))]
fn lock_file_exclusive(_file: &fs::File) -> Result<(), FileLockError> {
    Err(FileLockError::Io(
        "当前目标平台缺少受支持的排他文件锁原语".to_string(),
    ))
}

#[cfg(not(any(windows, unix)))]
fn unlock_file_exclusive(_file: &fs::File) {}

impl CrossPlatformFileLock {
    /// 尝试以非阻塞方式获取指定路径的排他文件锁；已被占用返回 `FileLockError::Busy`。
    pub fn try_acquire(path: &Path) -> Result<Self, FileLockError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    FileLockError::Io(format!("创建锁目录 {} 失败: {err}", parent.display()))
                })?;
            }
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|err| FileLockError::Io(format!("打开锁文件 {} 失败: {err}", path.display())))?;
        lock_file_exclusive(&file)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            locked: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// 显式释放锁（与 Drop 语义一致）。
    pub fn release(mut self) {
        if self.locked {
            unlock_file_exclusive(&self.file);
            self.locked = false;
        }
    }
}

impl Drop for CrossPlatformFileLock {
    fn drop(&mut self) {
        if self.locked {
            unlock_file_exclusive(&self.file);
            self.locked = false;
        }
    }
}

// ---------------------------------------------------------------------------
// macOS LAContext + Keychain / Secure Enclave 桥接边界（编译期校验，Windows 宿主不参与编译）
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
pub mod macos_la_bridge {
    //! macOS 生物识别桥接边界：`LAContext`（LocalAuthentication）+ Keychain + Secure Enclave。
    //!
    //! 说明：本模块仅在 `target_os = "macos"` 编译；在 Windows 宿主机上登记为
    //! `UNVERIFIED on Windows host`，需在 macOS 真机执行 `cargo check` 与硬件冒烟。
    //! 零外部 Objective-C crate：仅使用 Objective-C runtime / Security.framework 标准 FFI
    //! 与 `/usr/bin/security` 系统工具作为边界探针，不引入任何网络访问。

    use std::ffi::{c_char, c_void, CString};
    use std::path::Path;
    use std::process::Command;

    pub const MACOS_LA_PROVIDER_NAME: &str = "macos_la_context_keychain";
    pub const LA_CONTEXT_CLASS: &str = "LAContext";
    pub const SECURITY_CLI_PATH: &str = "/usr/bin/security";
    pub const KEYCHAIN_ACCESSIBILITY_DEVICE_ONLY: &str =
        "kSecAttrAccessibleWhenUnlockedThisDeviceOnly";
    pub const K_SEC_ACCESS_CONTROL_USER_PRESENCE: u64 = 1 << 0;

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *const c_void;
        fn sel_registerName(name: *const c_char) -> *const c_void;
        #[allow(dead_code)]
        fn objc_msgSend();
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: *const c_void;
        fn SecAccessControlCreateWithFlags(
            allocator: *const c_void,
            protection: *const c_void,
            flags: u64,
            error: *mut *mut c_void,
        ) -> *mut c_void;
        fn CFRelease(cf: *const c_void);
    }

    /// 探测 Objective-C 运行时是否注册了 `LAContext` 与 `canEvaluatePolicy:error:` selector。
    pub fn la_context_available() -> bool {
        let class_name = match CString::new(LA_CONTEXT_CLASS) {
            Ok(value) => value,
            Err(_) => return false,
        };
        // SAFETY: CString 保证以 NUL 结尾，函数仅读取字符串字面量。
        let class = unsafe { objc_getClass(class_name.as_ptr()) };
        if class.is_null() {
            return false;
        }
        let selector = match CString::new("canEvaluatePolicy:error:") {
            Ok(value) => value,
            Err(_) => return false,
        };
        // SAFETY: 同上，selector 名称仅用于运行时查表。
        !unsafe { sel_registerName(selector.as_ptr()) }.is_null()
    }

    /// 通过系统 `/usr/bin/security` 探测当前用户 Keychain 是否可用（不读取任何秘密值）。
    pub fn keychain_available() -> bool {
        if !Path::new(SECURITY_CLI_PATH).is_file() {
            return false;
        }
        Command::new(SECURITY_CLI_PATH)
            .arg("list-keychains")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    /// 探测 Secure Enclave 硬件边界（Apple Silicon aarch64 / T2 机型具备，仍以运行时实测为准）。
    pub fn secure_enclave_hint_available() -> bool {
        cfg!(target_arch = "aarch64") && Path::new(SECURITY_CLI_PATH).is_file()
    }

    /// 通过 Security.framework 尝试构造 Secure Enclave 访问控制对象（仅边界探针，不落盘任何密钥）。
    pub fn probe_secure_enclave_access_control() -> bool {
        let mut error: *mut c_void = std::ptr::null_mut();
        // SAFETY: 传入系统有效 CFStringRef 常量与栈上 error 指针；返回对象释放一次。
        let control = unsafe {
            SecAccessControlCreateWithFlags(
                std::ptr::null(),
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                K_SEC_ACCESS_CONTROL_USER_PRESENCE,
                &mut error,
            )
        };
        if control.is_null() {
            return false;
        }
        // SAFETY: control 为 SecAccessControlCreateWithFlags 返回的 +1 引用。
        unsafe { CFRelease(control) };
        true
    }

    /// 桥接边界摘要（供诊断接口与真机 smoke 使用）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MacOsBridgeStatus {
        pub la_context_available: bool,
        pub keychain_available: bool,
        pub secure_enclave_hint: bool,
    }

    pub fn bridge_status() -> MacOsBridgeStatus {
        MacOsBridgeStatus {
            la_context_available: la_context_available(),
            keychain_available: keychain_available(),
            secure_enclave_hint: secure_enclave_hint_available(),
        }
    }
}

#[cfg(test)]
mod file_lock_tests {
    use super::*;

    #[test]
    fn cross_platform_file_lock_is_exclusive_and_released_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-file-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("single-instance.lock");
        let first = CrossPlatformFileLock::try_acquire(&path).unwrap();
        assert!(first.is_locked());
        match CrossPlatformFileLock::try_acquire(&path) {
            Err(FileLockError::Busy(_)) => {}
            other => panic!("second acquire must be Busy, got {other:?}"),
        }
        drop(first);
        let again = CrossPlatformFileLock::try_acquire(&path).unwrap();
        again.release();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::core::storage::envelope::VaultEnvelope;

    static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone, Copy)]
    enum MockSignMode {
        Hardware,
        Empty,
        Short,
        Forged,
        Zeroed,
        Reject(BiometricErrorCode),
    }

    struct MockBiometricBackend {
        hw_ok: bool,
        provider: &'static str,
        sign_mode: MockSignMode,
        presence_result: Result<(), BiometricErrorCode>,
        seed: [u8; KEY_LEN],
        keys: Mutex<HashMap<String, [u8; KEY_LEN]>>,
        deleted_keys: Mutex<Vec<String>>,
    }

    fn mock_hw_unavailable() -> BiometricError {
        BiometricError::new(BiometricErrorCode::HardwareUnavailable, "mock hardware unavailable")
    }

    impl MockBiometricBackend {
        fn ready() -> Self {
            Self::with_config(
                true,
                PASSPORT_KSP_PROVIDER_NAME,
                MockSignMode::Hardware,
                Ok(()),
                [0x42; KEY_LEN],
            )
        }

        fn with_config(
            hw_ok: bool,
            provider: &'static str,
            sign_mode: MockSignMode,
            presence_result: Result<(), BiometricErrorCode>,
            seed: [u8; KEY_LEN],
        ) -> Self {
            Self {
                hw_ok,
                provider,
                sign_mode,
                presence_result,
                seed,
                keys: Mutex::new(HashMap::new()),
                deleted_keys: Mutex::new(Vec::new()),
            }
        }
    }

    impl BiometricBackend for MockBiometricBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            if self.hw_ok {
                Ok(())
            } else {
                Err(mock_hw_unavailable())
            }
        }

        fn create_hardware_bound_key(&self, key_name: &str) -> Result<(), BiometricError> {
            if !self.hw_ok {
                return Err(mock_hw_unavailable());
            }
            let mut hasher = Sha256::new();
            hasher.update(self.seed);
            hasher.update(key_name.as_bytes());
            let digest = hasher.finalize();
            let mut key_seed = [0u8; KEY_LEN];
            key_seed.copy_from_slice(&digest);
            self.keys
                .lock()
                .unwrap()
                .insert(key_name.to_string(), key_seed);
            Ok(())
        }

        fn sign_with_user_presence(
            &self,
            key_name: &str,
            challenge: &[u8],
            _hwnd: Option<isize>,
            _reason: &str,
        ) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
            if !self.hw_ok {
                return Err(mock_hw_unavailable());
            }
            match self.sign_mode {
                MockSignMode::Hardware => {
                    if challenge.is_empty() {
                        return Err(BiometricError::new(
                            BiometricErrorCode::SlotInvalidated,
                            "mock empty challenge",
                        ));
                    }
                    let guard = self.keys.lock().unwrap();
                    let seed = guard.get(key_name).ok_or_else(|| {
                        BiometricError::new(BiometricErrorCode::SlotInvalidated, "mock key missing")
                    })?;
                    Ok(Zeroizing::new(mock_signature(seed, challenge)))
                }
                MockSignMode::Empty => Ok(Zeroizing::new(Vec::new())),
                MockSignMode::Short => Ok(Zeroizing::new(vec![0x33u8; 64])),
                MockSignMode::Forged => Ok(Zeroizing::new(mock_signature(&[0x5Au8; KEY_LEN], b"forged-signature-material"))),
                MockSignMode::Zeroed => Ok(Zeroizing::new(vec![0u8; MIN_HARDWARE_SIG_LEN])),
                MockSignMode::Reject(code) => {
                    Err(BiometricError::new(code, format!("mock rejected: {}", code.as_str())))
                }
            }
        }

        fn verify_user_presence(
            &self,
            _hwnd: Option<isize>,
            _reason: &str,
        ) -> Result<(), BiometricError> {
            if !self.hw_ok {
                return Err(mock_hw_unavailable());
            }
            match self.presence_result {
                Ok(()) => Ok(()),
                Err(code) => Err(BiometricError::new(code, format!("mock {}", code.as_str()))),
            }
        }

        fn delete_key(&self, key_name: &str) {
            self.deleted_keys.lock().unwrap().push(key_name.to_string());
            self.keys.lock().unwrap().remove(key_name);
        }

        fn provider_name(&self) -> &'static str {
            self.provider
        }
    }

    fn mock_signature(seed: &[u8; KEY_LEN], challenge: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(MIN_HARDWARE_SIG_LEN);
        for i in 0..8u8 {
            let mut hasher = Sha256::new();
            hasher.update(seed);
            hasher.update(challenge);
            hasher.update([i]);
            out.extend_from_slice(&hasher.finalize());
        }
        out
    }

    fn temp_bio_dir(tag: &str) -> PathBuf {
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "anchor_bio_test_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_envelope(generation: u64) -> (VaultEnvelope, VaultMasterKeys) {
        let keys = VaultMasterKeys {
            db_key: [0x11u8; KEY_LEN].into(),
            cold_root_key: [0x22u8; KEY_LEN].into(),
        };
        let hkdf_salt = [0x33u8; crate::core::crypto::SALT_LEN];
        let env = VaultEnvelope::forge_v2_with_test_params(
            b"biometric-test-passphrase-2026",
            None,
            crate::ipc::Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            &keys,
            &hkdf_salt,
            generation,
            Some("550e8400-e29b-41d4-a716-446655440000".to_string()),
        )
        .expect("create v2 envelope");
        (env, keys)
    }

    fn enrolled_fixture(tag: &str) -> (PathBuf, VaultEnvelope, VaultMasterKeys, MockBiometricBackend) {
        let dir = temp_bio_dir(tag);
        let (env, keys) = sample_envelope(1);
        let backend = MockBiometricBackend::ready();
        let status = enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &backend)
            .expect("fixture enroll");
        assert_eq!(status.status, BiometricStatus::AvailableEnrolled);
        (dir, env, keys, backend)
    }

    fn write_legacy_v1_slot(dir: &Path, env: &VaultEnvelope, key_name: &str) {
        let legacy = serde_json::json!({
            "version": LEGACY_BIO_SLOT_VERSION,
            "vault_id": derive_slot_vault_id(env),
            "generation": env.generation,
            "key_name": key_name,
            "provider": TPM_KSP_PROVIDER_NAME,
            "sealed_kek_b64": envelope::base64_encode(&[0x55u8; 256]),
            "nonce_b64": envelope::base64_encode(&[0x01u8; NONCE_LEN]),
            "wrapped_keys_b64": envelope::base64_encode(&[0x02u8; KEY_LEN * 2 + AEAD_TAG_LEN]),
            "created_at_ms": envelope::now_millis(),
        });
        fs::write(
            bio_slot_path(dir),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();
    }

    fn flip_b64_field(dir: &Path, field: &str) {
        let path = bio_slot_path(dir);
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let encoded = value[field].as_str().unwrap().to_string();
        let mut bytes = envelope::base64_decode(&encoded).unwrap();
        bytes[0] ^= 0x01;
        value[field] = serde_json::Value::String(envelope::base64_encode(&bytes));
        fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }

    #[test]
    fn biometric_adv18_v2_lifecycle_generation_and_disable() {
        let dir = temp_bio_dir("adv18_lifecycle");
        let (env, keys) = sample_envelope(1);
        let backend = MockBiometricBackend::ready();

        let st0 = probe_biometric_status(&dir, Some(&env), &backend);
        assert_eq!(st0.status, BiometricStatus::AvailableNotEnrolled);
        assert_eq!(st0.provider, PASSPORT_KSP_PROVIDER_NAME);

        let st1 = enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &backend)
            .expect("enroll v2");
        assert_eq!(st1.status, BiometricStatus::AvailableEnrolled);
        assert!(st1.enrolled);

        let raw = fs::read_to_string(bio_slot_path(&dir)).unwrap();
        let slot: BiometricSlotFile = serde_json::from_str(&raw).unwrap();
        assert_eq!(slot.version, BIO_SLOT_VERSION);
        assert_eq!(slot.version, 2);
        assert_eq!(slot.provider, PASSPORT_KSP_PROVIDER_NAME);
        assert_eq!(slot.kdf_domain.as_deref(), Some(PASSPORT_KDF_DOMAIN_V2));
        assert_eq!(
            envelope::base64_decode(slot.challenge_b64.as_deref().unwrap())
                .unwrap()
                .len(),
            PASSPORT_CHALLENGE_LEN
        );
        assert_eq!(
            envelope::base64_decode(slot.unwrap_salt_b64.as_deref().unwrap())
                .unwrap()
                .len(),
            PASSPORT_SALT_LEN
        );
        assert_eq!(
            envelope::base64_decode(slot.sealed_kek_nonce_b64.as_deref().unwrap())
                .unwrap()
                .len(),
            NONCE_LEN
        );
        assert_eq!(
            envelope::base64_decode(slot.sealed_kek_ct_b64.as_deref().unwrap())
                .unwrap()
                .len(),
            KEY_LEN + AEAD_TAG_LEN
        );
        assert_eq!(
            envelope::base64_decode(slot.sig_sha256_b64.as_deref().unwrap())
                .unwrap()
                .len(),
            SIG_SHA256_LEN
        );
        assert_eq!(
            envelope::base64_decode(&slot.nonce_b64).unwrap().len(),
            NONCE_LEN
        );
        assert_eq!(
            envelope::base64_decode(&slot.wrapped_keys_b64).unwrap().len(),
            KEY_LEN * 2 + AEAD_TAG_LEN
        );
        assert!(slot.sealed_kek_b64.is_none());
        for secret in [
            crypto::hex_encode(keys.db_key.as_slice()),
            crypto::hex_encode(keys.cold_root_key.as_slice()),
            envelope::base64_encode(keys.db_key.as_slice()),
            envelope::base64_encode(keys.cold_root_key.as_slice()),
        ] {
            assert!(!raw.contains(&secret), "v2 槽位不得包含主密钥明文");
        }

        let unsealed = unseal_master_keys_with_backend(&dir, &env, None, &backend)
            .expect("unseal v2");
        assert_eq!(unsealed.db_key, keys.db_key);
        assert_eq!(unsealed.cold_root_key, keys.cold_root_key);

        let mut rotated_env = env.clone();
        rotated_env.generation = 2;
        let err = unseal_master_keys_with_backend(&dir, &rotated_env, None, &backend)
            .err()
            .expect("rotated generation must invalidate slot");
        assert_eq!(err.detail.as_deref(), Some("slot_invalidated"));
        assert!(!bio_slot_path(&dir).exists());
        assert!(backend.keys.lock().unwrap().is_empty());
        assert!(backend
            .deleted_keys
            .lock()
            .unwrap()
            .iter()
            .any(|k| k == &slot.key_name));

        enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &backend)
            .expect("re-enroll before disable");
        let disabled = disable_biometric_slot_with_backend(&dir, Some(&env), &backend);
        assert_eq!(disabled.status, BiometricStatus::AvailableNotEnrolled);
        assert!(!bio_slot_path(&dir).exists());
        assert!(backend.keys.lock().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_adv18_tamper_aad_and_ciphertext_rejected() {
        for field in ["sealed_kek_ct_b64", "wrapped_keys_b64"] {
            let tag = format!("adv18_flip_{field}");
            let (dir, env, _keys, backend) = enrolled_fixture(&tag);
            flip_b64_field(&dir, field);
            let err = unseal_master_keys_with_backend(&dir, &env, None, &backend)
                .err()
                .expect("tampered ciphertext must be rejected");
            assert_eq!(err.detail.as_deref(), Some("slot_invalidated"));
            assert!(!bio_slot_path(&dir).exists());
            let _ = fs::remove_dir_all(&dir);
        }

        // AAD 绑定校验：同一 UnwrapKey/密文/nonce 但改用错误 AAD 重新封装，必须 AEAD 拒绝。
        let (dir, env, _keys, backend) = enrolled_fixture("adv18_aad_tamper");
        let slot = load_bio_slot(&dir).unwrap();
        let challenge = envelope::base64_decode(slot.challenge_b64.as_deref().unwrap()).unwrap();
        let sig = backend
            .sign_with_user_presence(&slot.key_name, &challenge, None, "test")
            .unwrap();
        let mut salt = [0u8; PASSPORT_SALT_LEN];
        salt.copy_from_slice(
            &envelope::base64_decode(slot.unwrap_salt_b64.as_deref().unwrap()).unwrap(),
        );
        let unwrap_key = derive_passport_unwrap_key(
            sig.as_slice(),
            &salt,
            &slot.vault_id,
            slot.generation,
            PASSPORT_KDF_DOMAIN_V2,
        )
        .unwrap();
        let nonce = envelope::base64_decode(slot.sealed_kek_nonce_b64.as_deref().unwrap()).unwrap();
        let ct = envelope::base64_decode(slot.sealed_kek_ct_b64.as_deref().unwrap()).unwrap();
        let cipher = XChaCha20Poly1305::new(unwrap_key.as_slice().into());
        let good_aad = sealed_kek_aad(&slot.vault_id, slot.generation);
        let bio_kek = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &good_aad,
                    },
                )
                .unwrap(),
        );
        let bad_aad = sealed_kek_aad(&slot.vault_id, slot.generation + 1);
        let ct_bad_aad = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: bio_kek.as_slice(),
                    aad: &bad_aad,
                },
            )
            .unwrap();
        let mut tampered = slot.clone();
        tampered.sealed_kek_ct_b64 = Some(envelope::base64_encode(&ct_bad_aad));
        save_bio_slot_atomic(&dir, &tampered).unwrap();
        let err = unseal_master_keys_with_backend(&dir, &env, None, &backend)
            .err()
            .expect("AAD tamper must be rejected");
        assert_eq!(err.detail.as_deref(), Some("slot_invalidated"));
        assert!(!bio_slot_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn assert_attack_rejected(tag: &str, attack: MockBiometricBackend, expected_detail: &str) {
        let dir = temp_bio_dir(tag);
        let (env, keys) = sample_envelope(1);
        let legit = MockBiometricBackend::ready();
        enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &legit).unwrap();

        // 独立同用户进程直接读取磁盘槽位：仅见密文/挑战/盐/签名摘要，无硬件密钥与主密钥。
        let raw = fs::read_to_string(bio_slot_path(&dir)).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(raw.as_bytes()).unwrap();
        assert_eq!(parsed["version"], 2);
        assert_eq!(parsed["provider"], PASSPORT_KSP_PROVIDER_NAME);
        let stored_hash =
            envelope::base64_decode(parsed["sig_sha256_b64"].as_str().unwrap()).unwrap();
        assert!(
            validate_hardware_signature(&stored_hash).is_err(),
            "sig_sha256_b64 不能被当作硬件签名使用"
        );
        for secret in [
            crypto::hex_encode(keys.db_key.as_slice()),
            crypto::hex_encode(keys.cold_root_key.as_slice()),
            envelope::base64_encode(keys.db_key.as_slice()),
            envelope::base64_encode(keys.cold_root_key.as_slice()),
        ] {
            assert!(!raw.contains(&secret), "v2 槽位不得包含主密钥明文");
        }

        let err = unseal_master_keys_with_backend(&dir, &env, None, &attack)
            .err()
            .expect("attack must be rejected");
        assert_eq!(err.detail.as_deref(), Some(expected_detail));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_adv18_red_team_forged_empty_and_unauthenticated_attacks() {
        let provider = PASSPORT_KSP_PROVIDER_NAME;
        assert_attack_rejected(
            "adv18_empty_sig",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Empty,
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "hardware_unavailable",
        );
        assert_attack_rejected(
            "adv18_short_sig",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Short,
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "hardware_unavailable",
        );
        assert_attack_rejected(
            "adv18_zeroed_sig",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Zeroed,
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "hardware_unavailable",
        );
        assert_attack_rejected(
            "adv18_forged_sig",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Forged,
                Ok(()),
                [0x99; KEY_LEN],
            ),
            "slot_invalidated",
        );
        // 无本机硬件密钥 / 未认证 KSP 回调：OpenAsync 失败或请求被拒绝。
        assert_attack_rejected(
            "adv18_missing_key",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Hardware,
                Ok(()),
                [0x99; KEY_LEN],
            ),
            "slot_invalidated",
        );
        assert_attack_rejected(
            "adv18_rejected_locked",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Reject(BiometricErrorCode::LockedOut),
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "locked_out",
        );
        assert_attack_rejected(
            "adv18_rejected_cancel",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Reject(BiometricErrorCode::UserCancelled),
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "user_cancelled",
        );
        assert_attack_rejected(
            "adv18_rejected_hw",
            MockBiometricBackend::with_config(
                true,
                provider,
                MockSignMode::Reject(BiometricErrorCode::HardwareUnavailable),
                Ok(()),
                [0x42; KEY_LEN],
            ),
            "hardware_unavailable",
        );
    }

    #[test]
    fn biometric_adv18_forged_signature_cannot_derive_bio_kek() {
        let (dir, env, keys, backend) = enrolled_fixture("adv18_forged_bio_kek");
        let slot = load_bio_slot(&dir).unwrap();
        let mut salt = [0u8; PASSPORT_SALT_LEN];
        salt.copy_from_slice(
            &envelope::base64_decode(slot.unwrap_salt_b64.as_deref().unwrap()).unwrap(),
        );
        let forged_sig = mock_signature(&[0x5Au8; KEY_LEN], b"forged-signature-material");
        validate_hardware_signature(&forged_sig).unwrap();
        let unwrap_key = derive_passport_unwrap_key(
            &forged_sig,
            &salt,
            &slot.vault_id,
            slot.generation,
            PASSPORT_KDF_DOMAIN_V2,
        )
        .unwrap();
        let nonce = envelope::base64_decode(slot.sealed_kek_nonce_b64.as_deref().unwrap()).unwrap();
        let ct = envelope::base64_decode(slot.sealed_kek_ct_b64.as_deref().unwrap()).unwrap();
        let aad = sealed_kek_aad(&slot.vault_id, slot.generation);
        let cipher = XChaCha20Poly1305::new(unwrap_key.as_slice().into());
        assert!(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .is_err(),
            "伪造硬件签名不得解出 BioKEK"
        );

        let unsealed = unseal_master_keys_with_backend(&dir, &env, None, &backend).unwrap();
        assert_eq!(unsealed.db_key, keys.db_key);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_adv18_legacy_v1_slot_fails_closed_and_cleanup() {
        let dir = temp_bio_dir("adv18_legacy_v1");
        let (env, keys) = sample_envelope(1);
        let backend = MockBiometricBackend::ready();
        let vid = derive_slot_vault_id(&env);
        let legacy_key_name = derive_tpm_key_name(&vid);

        backend
            .keys
            .lock()
            .unwrap()
            .insert(legacy_key_name.clone(), [0x77u8; KEY_LEN]);
        write_legacy_v1_slot(&dir, &env, &legacy_key_name);

        let st = probe_biometric_status(&dir, Some(&env), &backend);
        assert_eq!(st.status, BiometricStatus::AvailableNotEnrolled);

        let err = unseal_master_keys_with_backend(&dir, &env, None, &backend)
            .err()
            .expect("v1 slot must fail closed");
        assert_eq!(err.detail.as_deref(), Some("slot_invalidated"));
        assert!(err.message.contains("旧版生物识别槽位已按安全策略废弃"));
        assert!(!bio_slot_path(&dir).exists());
        assert!(backend.keys.lock().unwrap().is_empty());
        assert!(backend
            .deleted_keys
            .lock()
            .unwrap()
            .iter()
            .any(|k| k == &legacy_key_name));

        backend
            .keys
            .lock()
            .unwrap()
            .insert(legacy_key_name.clone(), [0x77u8; KEY_LEN]);
        write_legacy_v1_slot(&dir, &env, &legacy_key_name);
        let disabled = disable_biometric_slot_with_backend(&dir, Some(&env), &backend);
        assert_eq!(disabled.status, BiometricStatus::AvailableNotEnrolled);
        assert!(!bio_slot_path(&dir).exists());
        assert!(backend.keys.lock().unwrap().is_empty());

        backend
            .keys
            .lock()
            .unwrap()
            .insert(legacy_key_name.clone(), [0x77u8; KEY_LEN]);
        write_legacy_v1_slot(&dir, &env, &legacy_key_name);
        let st2 = enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &backend)
            .expect("rebind over v1 slot");
        assert_eq!(st2.status, BiometricStatus::AvailableEnrolled);
        let slot = load_bio_slot(&dir).unwrap();
        assert_eq!(slot.version, BIO_SLOT_VERSION);
        assert_eq!(slot.provider, PASSPORT_KSP_PROVIDER_NAME);
        assert!(slot.sealed_kek_b64.is_none());
        let unsealed = unseal_master_keys_with_backend(&dir, &env, None, &backend)
            .expect("v2 unseal after rebind");
        assert_eq!(unsealed.db_key, keys.db_key);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_adv18_non_windows_probe_reports_hardware_unavailable() {
        let dir = temp_bio_dir("adv18_non_windows");
        let (env, keys) = sample_envelope(1);
        let stub = fallback_backend::UnsupportedBiometricBackend;
        let st = probe_biometric_status(&dir, Some(&env), &stub);
        assert_eq!(st.status, BiometricStatus::HardwareUnavailable);
        assert_ne!(st.status, BiometricStatus::DisabledNoDpapi);
        assert_eq!(st.provider, "unsupported_platform");
        assert_eq!(
            st.detail.as_deref(),
            Some("当前系统暂未接入硬件生物识别，请使用主口令解锁")
        );
        assert!(!st.enrolled);

        let err = verify_biometric_consent_with_backend(None, None, &stub)
            .err()
            .unwrap();
        assert_eq!(err.detail.as_deref(), Some("hardware_unavailable"));
        let enroll_err = enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &stub)
            .err()
            .unwrap();
        assert_eq!(enroll_err.detail.as_deref(), Some("hardware_unavailable"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_error_codes_frozen_for_cancelled_locked_and_unavailable() {
        let (dir, env, _keys, ready) = enrolled_fixture("errors_frozen");

        let cancelled = MockBiometricBackend::with_config(
            true,
            PASSPORT_KSP_PROVIDER_NAME,
            MockSignMode::Reject(BiometricErrorCode::UserCancelled),
            Ok(()),
            [0x42; KEY_LEN],
        );
        let err_cancel = unseal_master_keys_with_backend(&dir, &env, None, &cancelled)
            .err()
            .unwrap();
        assert_eq!(err_cancel.detail.as_deref(), Some("user_cancelled"));

        let locked = MockBiometricBackend::with_config(
            true,
            PASSPORT_KSP_PROVIDER_NAME,
            MockSignMode::Reject(BiometricErrorCode::LockedOut),
            Ok(()),
            [0x42; KEY_LEN],
        );
        let err_lock = unseal_master_keys_with_backend(&dir, &env, None, &locked)
            .err()
            .unwrap();
        assert_eq!(err_lock.detail.as_deref(), Some("locked_out"));

        let no_hw = MockBiometricBackend::with_config(
            false,
            PASSPORT_KSP_PROVIDER_NAME,
            MockSignMode::Hardware,
            Ok(()),
            [0x42; KEY_LEN],
        );
        let st_no_hw = probe_biometric_status(&dir, Some(&env), &no_hw);
        assert_eq!(st_no_hw.status, BiometricStatus::HardwareUnavailable);
        assert_eq!(st_no_hw.detail.as_deref(), Some("hardware_unavailable"));
        let err_hw = verify_biometric_consent_with_backend(None, None, &no_hw)
            .err()
            .unwrap();
        assert_eq!(err_hw.detail.as_deref(), Some("hardware_unavailable"));

        let _ = fs::remove_dir_all(&dir);
        drop(ready);
    }
}
