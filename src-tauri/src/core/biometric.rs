//! Anchor Vault v1.0 · PC 硬件生物识别解锁与高敏二次核验（Windows Hello + CNG/TPM KSP）。
//!
//! 安全红线：
//! 1. 严禁裸 DPAPI 存明文 DEK；所有硬件槽必须通过 CNG 硬件平台密钥存储提供程序
//!    (`Microsoft Platform Crypto Provider`, TPM 2.0) 生成不可导出 RSA-2048 密钥，
//!    使用 RSA-OAEP SHA-256 封装随机 32 字节 BioKEK，再用 XChaCha20-Poly1305 + AAD(vault_id, generation)
//!    封装 `db_key || cold_root_key`。
//! 2. 严禁引入 `tokio`；WinRT `UserConsentVerifier` 异步调用统一使用 `windows-future` 同步 `.join()`。
//! 3. 任何主口令/密钥轮换推进 `generation` 后，旧生物识别槽立即失效并返回 `slot_invalidated`。
//! 4. 状态枚举与错误码严格冻结，绝不向前端暴露原始 Win32/HRESULT 栈信息。

use std::fs;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::crypto::{self, VaultMasterKeys, KEY_LEN, NONCE_LEN};
use crate::core::storage::envelope::{self, VaultEnvelope};
use crate::ipc::{BiometricStatus, BiometricStatusDto, IpcError, IpcErrorCode};

pub const BIO_SLOT_FILENAME: &str = "vault.bio_slot.json";
pub const TPM_KSP_PROVIDER_NAME: &str = "Microsoft Platform Crypto Provider";
const BIO_SLOT_VERSION: u32 = 1;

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

/// 磁盘持久化生物识别硬件槽（无明文密钥，绑定 vault_id + generation）。
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiometricSlotFile {
    pub version: u32,
    pub vault_id: String,
    pub generation: u64,
    pub key_name: String,
    pub provider: String,
    pub sealed_kek_b64: String,
    pub nonce_b64: String,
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
            .field("sealed_kek_b64", &"<redacted>")
            .field("wrapped_keys_b64", &"<redacted>")
            .finish()
    }
}

/// 硬件生物识别与 TPM KSP 抽象（生产接 Windows Hello + NCrypt，测试期可无硬件确定性注入）。
pub trait BiometricBackend: Send + Sync {
    fn check_hardware_ready(&self) -> Result<(), BiometricError>;
    fn request_user_consent(&self, hwnd: Option<isize>, message: &str)
        -> Result<(), BiometricError>;
    fn seal_kek(&self, key_name: &str, kek: &[u8; KEY_LEN]) -> Result<Vec<u8>, BiometricError>;
    fn unseal_kek(
        &self,
        key_name: &str,
        sealed_kek: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, BiometricError>;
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

pub fn derive_tpm_key_name(vault_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"anchor-vault/tpm-key/v1:");
    hasher.update(vault_id.as_bytes());
    let digest = hasher.finalize();
    format!("AnchorVault.BioSlot.{}", crypto::hex_encode(&digest[..8]))
}

fn slot_aad(vault_id: &str, generation: u64) -> Vec<u8> {
    format!("anchor-vault/bio-slot/v1:{vault_id}:{generation}").into_bytes()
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
    fs::write(&tmp, &json).map_err(|e| IpcError::storage(format!("写入生物识别槽临时文件失败: {e}")))?;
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

/// 只读探测当前金库的生物识别状态（不弹窗、不运行 Argon2id、不开库）。
pub fn probe_biometric_status(
    data_dir: &Path,
    envelope: Option<&VaultEnvelope>,
    backend: &dyn BiometricBackend,
) -> BiometricStatusDto {
    let generation = envelope.map(|e| e.generation).unwrap_or(1);
    let hw_check = backend.check_hardware_ready();
    if let Err(err) = hw_check {
        let status = if cfg!(windows) {
            BiometricStatus::HardwareUnavailable
        } else {
            BiometricStatus::DisabledNoDpapi
        };
        return BiometricStatusDto {
            status,
            enrolled: false,
            generation,
            provider: backend.provider_name().to_string(),
            detail: Some(err.code.as_str().to_string()),
        };
    }

    let valid_slot = envelope.and_then(|env| {
        let slot = load_bio_slot(data_dir)?;
        let expected_vid = derive_slot_vault_id(env);
        if slot.version == BIO_SLOT_VERSION
            && slot.vault_id == expected_vid
            && slot.generation == env.generation
        {
            Some(slot)
        } else {
            None
        }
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
    backend
        .request_user_consent(hwnd, "验证身份以启用 Anchor Vault Windows Hello 快速解锁")
        .map_err(BiometricError::into_ipc_error)?;

    let vault_id = derive_slot_vault_id(envelope);
    let key_name = derive_tpm_key_name(&vault_id);
    let bio_kek = Zeroizing::new(
        crypto::random_bytes::<KEY_LEN>()
            .map_err(|e| IpcError::storage(format!("生成生物识别封装密钥失败: {e}")))?,
    );
    let sealed_kek = backend
        .seal_kek(&key_name, &bio_kek)
        .map_err(BiometricError::into_ipc_error)?;

    let nonce_bytes = crypto::random_bytes::<NONCE_LEN>()
        .map_err(|e| IpcError::storage(format!("生成生物识别随机 Nonce 失败: {e}")))?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(KEY_LEN * 2));
    plaintext.extend_from_slice(master_keys.db_key.as_slice());
    plaintext.extend_from_slice(master_keys.cold_root_key.as_slice());

    let aad = slot_aad(&vault_id, envelope.generation);
    let cipher = XChaCha20Poly1305::new(bio_kek.as_slice().into());
    let wrapped = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| IpcError::storage("生物识别密钥槽 AEAD 封装失败"))?;

    let slot = BiometricSlotFile {
        version: BIO_SLOT_VERSION,
        vault_id,
        generation: envelope.generation,
        key_name,
        provider: backend.provider_name().to_string(),
        sealed_kek_b64: envelope::base64_encode(&sealed_kek),
        nonce_b64: envelope::base64_encode(&nonce_bytes),
        wrapped_keys_b64: envelope::base64_encode(&wrapped),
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

    let expected_vid = derive_slot_vault_id(envelope);
    if slot.version != BIO_SLOT_VERSION
        || slot.vault_id != expected_vid
        || slot.generation != envelope.generation
    {
        remove_bio_slot_file(data_dir);
        backend.delete_key(&slot.key_name);
        return Err(BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "主口令或金库代际已更新，旧生物识别槽已自动作废，请使用主口令解锁后重新绑定",
        )
        .into_ipc_error());
    }

    backend
        .request_user_consent(hwnd, "验证身份以解锁 Anchor Vault")
        .map_err(BiometricError::into_ipc_error)?;

    let sealed_kek = envelope::base64_decode(&slot.sealed_kek_b64).map_err(|_| {
        remove_bio_slot_file(data_dir);
        BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "生物识别槽数据已损坏，已自动清除，请使用主口令解锁",
        )
        .into_ipc_error()
    })?;
    let nonce_bytes = envelope::base64_decode(&slot.nonce_b64).map_err(|_| {
        remove_bio_slot_file(data_dir);
        BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "生物识别槽 Nonce 损坏，已自动清除，请使用主口令解锁",
        )
        .into_ipc_error()
    })?;
    let wrapped = envelope::base64_decode(&slot.wrapped_keys_b64).map_err(|_| {
        remove_bio_slot_file(data_dir);
        BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "生物识别槽密文损坏，已自动清除，请使用主口令解锁",
        )
        .into_ipc_error()
    })?;
    if nonce_bytes.len() != NONCE_LEN {
        remove_bio_slot_file(data_dir);
        return Err(BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "生物识别槽 Nonce 长度非法，已自动清除",
        )
        .into_ipc_error());
    }

    let bio_kek = backend.unseal_kek(&slot.key_name, &sealed_kek).map_err(|err| {
        if err.code == BiometricErrorCode::SlotInvalidated {
            remove_bio_slot_file(data_dir);
        }
        err.into_ipc_error()
    })?;

    let aad = slot_aad(&expected_vid, envelope.generation);
    let cipher = XChaCha20Poly1305::new(bio_kek.as_slice().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: wrapped.as_slice(),
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| {
                remove_bio_slot_file(data_dir);
                BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "生物识别槽硬件解封校验失败，已自动作废，请使用主口令解锁",
                )
                .into_ipc_error()
            })?,
    );
    if plaintext.len() != KEY_LEN * 2 {
        remove_bio_slot_file(data_dir);
        return Err(BiometricError::new(
            BiometricErrorCode::SlotInvalidated,
            "生物识别槽主密钥长度异常，已自动清除",
        )
        .into_ipc_error());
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
        .request_user_consent(hwnd, msg)
        .map_err(BiometricError::into_ipc_error)
}

#[cfg(windows)]
mod windows_backend {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows::core::{factory, HSTRING, PCWSTR};
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt, NCryptFinalizeKey,
        NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
        BCRYPT_OAEP_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
        NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY, NCRYPT_OVERWRITE_KEY_FLAG,
        NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    use zeroize::Zeroizing;

    use super::{BiometricBackend, BiometricError, BiometricErrorCode, TPM_KSP_PROVIDER_NAME};
    use crate::core::crypto::KEY_LEN;

    pub struct WindowsHelloTpmBackend;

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

    struct NcryptKey(NCRYPT_KEY_HANDLE);
    impl Drop for NcryptKey {
        fn drop(&mut self) {
            if self.0 .0 != 0 {
                let _ = unsafe { NCryptFreeObject(self.0.into()) };
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn open_tpm_provider() -> Result<NcryptProv, BiometricError> {
        let mut h_prov = NCRYPT_PROV_HANDLE::default();
        let status =
            unsafe { NCryptOpenStorageProvider(&mut h_prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
        if status.is_err() || h_prov.0 == 0 {
            return Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                "本机未检测到可用的硬件 TPM KSP（Microsoft Platform Crypto Provider）",
            ));
        }
        Ok(NcryptProv(h_prov))
    }

    impl BiometricBackend for WindowsHelloTpmBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            let _com = ComGuard::init();
            let _prov = open_tpm_provider()?;

            let op = UserConsentVerifier::CheckAvailabilityAsync().map_err(|_| {
                BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "无法查询 Windows Hello 可用性",
                )
            })?;
            let avail = op.join().map_err(|_| {
                BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "Windows Hello 可用性探测失败",
                )
            })?;
            match avail {
                UserConsentVerifierAvailability::Available => Ok(()),
                UserConsentVerifierAvailability::DisabledByPolicy => Err(BiometricError::new(
                    BiometricErrorCode::LockedOut,
                    "Windows Hello 已被系统策略禁用",
                )),
                _ => Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "本机尚未配置或启用 Windows Hello（PIN / 指纹 / 面部）",
                )),
            }
        }

        fn request_user_consent(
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
                            BiometricError::new(
                                BiometricErrorCode::HardwareUnavailable,
                                "无法初始化 Windows Hello 窗口验证接口",
                            )
                        },
                    )?;
                let op = unsafe {
                    interop.RequestVerificationForWindowAsync::<windows_future::IAsyncOperation<UserConsentVerificationResult>>(target_hwnd, &hmsg)
                }
                .map_err(|_| {
                    BiometricError::new(
                        BiometricErrorCode::HardwareUnavailable,
                        "拉起 Windows Hello 验证窗口失败",
                    )
                })?;
                op.join().map_err(|_| {
                    BiometricError::new(
                        BiometricErrorCode::HardwareUnavailable,
                        "等待 Windows Hello 验证结果失败",
                    )
                })?
            } else {
                let op = UserConsentVerifier::RequestVerificationAsync(&hmsg).map_err(|_| {
                    BiometricError::new(
                        BiometricErrorCode::HardwareUnavailable,
                        "拉起 Windows Hello 验证失败",
                    )
                })?;
                op.join().map_err(|_| {
                    BiometricError::new(
                        BiometricErrorCode::HardwareUnavailable,
                        "等待 Windows Hello 验证结果失败",
                    )
                })?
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
                _ => Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "Windows Hello 设备当前不可用，请改用主口令",
                )),
            }
        }

        fn seal_kek(
            &self,
            key_name: &str,
            kek: &[u8; KEY_LEN],
        ) -> Result<Vec<u8>, BiometricError> {
            let prov = open_tpm_provider()?;
            let wide_name = to_wide(key_name);
            let mut h_key = NCRYPT_KEY_HANDLE::default();
            let create_status = unsafe {
                NCryptCreatePersistedKey(
                    prov.0,
                    &mut h_key,
                    NCRYPT_RSA_ALGORITHM,
                    PCWSTR(wide_name.as_ptr()),
                    Default::default(),
                    NCRYPT_OVERWRITE_KEY_FLAG,
                )
            };
            if create_status.is_err() || h_key.0 == 0 {
                return Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "无法在硬件 TPM 中创建不可导出 RSA 密钥",
                ));
            }
            let key = NcryptKey(h_key);

            let key_len: u32 = 2048;
            let _ = unsafe {
                NCryptSetProperty(
                    key.0.into(),
                    NCRYPT_LENGTH_PROPERTY,
                    &key_len.to_le_bytes(),
                    NCRYPT_FLAGS(0),
                )
            };

            let finalize_status = unsafe { NCryptFinalizeKey(key.0, NCRYPT_FLAGS(0)) };
            if finalize_status.is_err() {
                return Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "TPM 密钥固化失败",
                ));
            }

            let padding = BCRYPT_OAEP_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                pbLabel: ptr::null_mut(),
                cbLabel: 0,
            };
            let mut out_len: u32 = 0;
            let size_status = unsafe {
                NCryptEncrypt(
                    key.0,
                    Some(kek),
                    Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const std::ffi::c_void),
                    None,
                    &mut out_len,
                    NCRYPT_PAD_OAEP_FLAG,
                )
            };
            if size_status.is_err() || out_len == 0 {
                return Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "TPM RSA-OAEP 封装长度探测失败",
                ));
            }
            let mut out = vec![0u8; out_len as usize];
            let mut written: u32 = 0;
            let enc_status = unsafe {
                NCryptEncrypt(
                    key.0,
                    Some(kek),
                    Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const std::ffi::c_void),
                    Some(out.as_mut_slice()),
                    &mut written,
                    NCRYPT_PAD_OAEP_FLAG,
                )
            };
            if enc_status.is_err() || written == 0 {
                return Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "TPM RSA-OAEP 封装 BioKEK 失败",
                ));
            }
            out.truncate(written as usize);
            Ok(out)
        }

        fn unseal_kek(
            &self,
            key_name: &str,
            sealed_kek: &[u8],
        ) -> Result<Zeroizing<[u8; KEY_LEN]>, BiometricError> {
            let prov = open_tpm_provider()?;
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
            if open_status.is_err() || h_key.0 == 0 {
                return Err(BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "未找到对应的 TPM 硬件密钥（可能已重置或更换设备），请改用主口令解锁后重新绑定",
                ));
            }
            let key = NcryptKey(h_key);

            let padding = BCRYPT_OAEP_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                pbLabel: ptr::null_mut(),
                cbLabel: 0,
            };
            let mut out_len: u32 = 0;
            let size_status = unsafe {
                NCryptDecrypt(
                    key.0,
                    Some(sealed_kek),
                    Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const std::ffi::c_void),
                    None,
                    &mut out_len,
                    NCRYPT_PAD_OAEP_FLAG,
                )
            };
            if size_status.is_err() || out_len == 0 {
                return Err(BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "TPM 硬件解封长度探测失败，生物识别槽已失效",
                ));
            }
            let mut buf = Zeroizing::new(vec![0u8; out_len as usize]);
            let mut written: u32 = 0;
            let dec_status = unsafe {
                NCryptDecrypt(
                    key.0,
                    Some(sealed_kek),
                    Some(&padding as *const BCRYPT_OAEP_PADDING_INFO as *const std::ffi::c_void),
                    Some(buf.as_mut_slice()),
                    &mut written,
                    NCRYPT_PAD_OAEP_FLAG,
                )
            };
            if dec_status.is_err() || (written as usize) != KEY_LEN {
                return Err(BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "TPM 硬件解封失败，生物识别槽已失效，请使用主口令解锁",
                ));
            }
            let mut kek = Zeroizing::new([0u8; KEY_LEN]);
            kek.copy_from_slice(&buf[..KEY_LEN]);
            Ok(kek)
        }

        fn delete_key(&self, key_name: &str) {
            if let Ok(prov) = open_tpm_provider() {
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
                    let del = unsafe { NCryptDeleteKey(h_key, 0) };
                    if del.is_err() {
                        let _ = unsafe { NCryptFreeObject(h_key.into()) };
                    }
                }
            }
        }

        fn provider_name(&self) -> &'static str {
            TPM_KSP_PROVIDER_NAME
        }
    }
}

#[cfg(not(windows))]
mod fallback_backend {
    use zeroize::Zeroizing;

    use super::{BiometricBackend, BiometricError, BiometricErrorCode};
    use crate::core::crypto::KEY_LEN;

    pub struct UnsupportedBiometricBackend;

    impl BiometricBackend for UnsupportedBiometricBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                "当前操作系统平台尚未启用硬件生物识别",
            ))
        }

        fn request_user_consent(
            &self,
            _hwnd: Option<isize>,
            _message: &str,
        ) -> Result<(), BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                "当前操作系统平台尚未启用硬件生物识别",
            ))
        }

        fn seal_kek(
            &self,
            _key_name: &str,
            _kek: &[u8; KEY_LEN],
        ) -> Result<Vec<u8>, BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                "当前操作系统平台尚未启用硬件生物识别",
            ))
        }

        fn unseal_kek(
            &self,
            _key_name: &str,
            _sealed_kek: &[u8],
        ) -> Result<Zeroizing<[u8; KEY_LEN]>, BiometricError> {
            Err(BiometricError::new(
                BiometricErrorCode::HardwareUnavailable,
                "当前操作系统平台尚未启用硬件生物识别",
            ))
        }

        fn delete_key(&self, _key_name: &str) {}

        fn provider_name(&self) -> &'static str {
            "disabled_no_dpapi"
        }
    }
}

pub fn default_biometric_backend() -> &'static dyn BiometricBackend {
    #[cfg(windows)]
    {
        static BACKEND: windows_backend::WindowsHelloTpmBackend =
            windows_backend::WindowsHelloTpmBackend;
        &BACKEND
    }
    #[cfg(not(windows))]
    {
        static BACKEND: fallback_backend::UnsupportedBiometricBackend =
            fallback_backend::UnsupportedBiometricBackend;
        &BACKEND
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::core::storage::envelope::VaultEnvelope;

    struct MockBiometricBackend {
        hw_ok: bool,
        consent_result: Result<(), BiometricErrorCode>,
        keys: Mutex<HashMap<String, [u8; KEY_LEN]>>,
    }

    impl MockBiometricBackend {
        fn ready() -> Self {
            Self {
                hw_ok: true,
                consent_result: Ok(()),
                keys: Mutex::new(HashMap::new()),
            }
        }
    }

    impl BiometricBackend for MockBiometricBackend {
        fn check_hardware_ready(&self) -> Result<(), BiometricError> {
            if self.hw_ok {
                Ok(())
            } else {
                Err(BiometricError::new(
                    BiometricErrorCode::HardwareUnavailable,
                    "mock hardware unavailable",
                ))
            }
        }

        fn request_user_consent(
            &self,
            _hwnd: Option<isize>,
            _message: &str,
        ) -> Result<(), BiometricError> {
            match self.consent_result {
                Ok(()) => Ok(()),
                Err(code) => Err(BiometricError::new(code, format!("mock {}", code.as_str()))),
            }
        }

        fn seal_kek(
            &self,
            key_name: &str,
            kek: &[u8; KEY_LEN],
        ) -> Result<Vec<u8>, BiometricError> {
            let mask = [0xA5u8; KEY_LEN];
            self.keys.lock().unwrap().insert(key_name.to_string(), mask);
            let sealed: Vec<u8> = kek.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect();
            Ok(sealed)
        }

        fn unseal_kek(
            &self,
            key_name: &str,
            sealed_kek: &[u8],
        ) -> Result<Zeroizing<[u8; KEY_LEN]>, BiometricError> {
            let guard = self.keys.lock().unwrap();
            let mask = guard.get(key_name).ok_or_else(|| {
                BiometricError::new(BiometricErrorCode::SlotInvalidated, "mock key missing")
            })?;
            if sealed_kek.len() != KEY_LEN {
                return Err(BiometricError::new(
                    BiometricErrorCode::SlotInvalidated,
                    "mock sealed len mismatch",
                ));
            }
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            for i in 0..KEY_LEN {
                out[i] = sealed_kek[i] ^ mask[i];
            }
            Ok(out)
        }

        fn delete_key(&self, key_name: &str) {
            self.keys.lock().unwrap().remove(key_name);
        }

        fn provider_name(&self) -> &'static str {
            "Mock TPM KSP"
        }
    }

    fn temp_bio_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor_bio_test_{tag}_{}_{}",
            std::process::id(),
            envelope::now_millis()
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

    #[test]
    fn biometric_enroll_unseal_and_generation_invalidation_lifecycle() {
        let dir = temp_bio_dir("lifecycle");
        let (env, keys) = sample_envelope(1);
        let backend = MockBiometricBackend::ready();

        let st0 = probe_biometric_status(&dir, Some(&env), &backend);
        assert_eq!(st0.status, BiometricStatus::AvailableNotEnrolled);
        assert!(!st0.enrolled);

        let st1 = enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &backend)
            .expect("enroll should succeed");
        assert_eq!(st1.status, BiometricStatus::AvailableEnrolled);
        assert!(st1.enrolled);
        let raw_slot = fs::read_to_string(bio_slot_path(&dir)).unwrap();
        assert!(!raw_slot.contains(&crypto::hex_encode(keys.db_key.as_slice())));
        assert!(!raw_slot.contains(&crypto::hex_encode(keys.cold_root_key.as_slice())));

        let unsealed = unseal_master_keys_with_backend(&dir, &env, None, &backend)
            .expect("unseal should succeed");
        assert_eq!(unsealed.db_key, keys.db_key);
        assert_eq!(unsealed.cold_root_key, keys.cold_root_key);

        let mut rotated_env = env.clone();
        rotated_env.generation = 2;
        let err = unseal_master_keys_with_backend(&dir, &rotated_env, None, &backend)
            .err()
            .expect("rotated generation must invalidate slot");
        assert_eq!(err.detail.as_deref(), Some("slot_invalidated"));
        assert!(!bio_slot_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn biometric_error_codes_frozen_for_cancelled_locked_and_unavailable() {
        let dir = temp_bio_dir("errors");
        let (env, keys) = sample_envelope(1);

        let ready = MockBiometricBackend::ready();
        enroll_biometric_slot_with_backend(&dir, &env, &keys, None, &ready).unwrap();

        let cancelled = MockBiometricBackend {
            hw_ok: true,
            consent_result: Err(BiometricErrorCode::UserCancelled),
            keys: Mutex::new(ready.keys.lock().unwrap().clone()),
        };
        let err_cancel = unseal_master_keys_with_backend(&dir, &env, None, &cancelled)
            .err()
            .unwrap();
        assert_eq!(err_cancel.detail.as_deref(), Some("user_cancelled"));

        let locked = MockBiometricBackend {
            hw_ok: true,
            consent_result: Err(BiometricErrorCode::LockedOut),
            keys: Mutex::new(ready.keys.lock().unwrap().clone()),
        };
        let err_lock = unseal_master_keys_with_backend(&dir, &env, None, &locked)
            .err()
            .unwrap();
        assert_eq!(err_lock.detail.as_deref(), Some("locked_out"));

        let no_hw = MockBiometricBackend {
            hw_ok: false,
            consent_result: Ok(()),
            keys: Mutex::new(HashMap::new()),
        };
        let st_no_hw = probe_biometric_status(&dir, Some(&env), &no_hw);
        assert_eq!(st_no_hw.detail.as_deref(), Some("hardware_unavailable"));
        let err_hw = verify_biometric_consent_with_backend(None, None, &no_hw)
            .err()
            .unwrap();
        assert_eq!(err_hw.detail.as_deref(), Some("hardware_unavailable"));

        let _ = fs::remove_dir_all(&dir);
    }
}
