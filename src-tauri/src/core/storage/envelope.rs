//! `vault.envelope`：Argon2id KEK 包裹随机 RootKey 的原子信封。
//!
//! 设计要点（CH-14 / P1B）：
//! * 信封只包裹 32 字节 `RootKey`，SQLCipher 与 ColdStore 子密钥统一由
//!   `crypto::derive_subkeys(root_key, hkdf_salt)` 派生；
//! * `argon2_params` 一旦写入即视为不可变头部，解锁时**逐字**读取，绝不按
//!   宿主 CPU 核数漂移；
//! * AEAD AAD 覆盖 `version / argon2_params / kdf_salt / hkdf_salt / nonce /
//!   recovery_slots`，但**排除**可变的 `failed_attempts` 与 `cooldown_until_ms`，
//!   因此失败计数落盘不会破坏下一次正确口令的解密；
//! * 原子写入顺序：唯一临时文件 -> `sync_all` -> 备份旧文件到
//!   `vault.envelope.bak` -> `fs::rename` 覆盖正式文件；
//! * 进程内按信封路径串行化，临时文件名包含 PID 与原子序号，主信封损坏时
//!   仅在 `.bak` 同代可完整解析的前提下恢复，绝不以坏主文件覆盖好备份。

#![allow(dead_code)] // Phase 3A v2 双槽/进程锁公开接缝，命令层接入前由契约测试覆盖。

use std::collections::HashMap;
use std::fs;
use std::fs::TryLockError;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use argon2::Params;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::bip39;
use crate::core::crypto::{
    self, CryptoError, MasterKey, VaultMasterKeys, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use crate::ipc::{Argon2Params, RecoverySlot};

pub const ENVELOPE_FILE: &str = "vault.envelope";
pub const ENVELOPE_BACKUP_FILE: &str = "vault.envelope.bak";
#[allow(dead_code)] // 仅作为测试断言用的历史固定名；生产使用唯一临时文件。
pub const ENVELOPE_TMP_FILE: &str = "vault.envelope.tmp";
pub const ENVELOPE_VERSION: u32 = 1;
pub const ENVELOPE_VERSION_V2: u32 = 2;
pub const ENVELOPE_PENDING_FILE: &str = "vault.envelope.pending";
pub const VAULT_LOCK_FILE: &str = "vault.lock";

/// CH-14 生产最低强度：64 MiB / 3 次迭代 / 并行度 1..=4。
pub const MIN_ARGON2_MEMORY_KIB: u32 = 65_536;
pub const MIN_ARGON2_ITERATIONS: u32 = 3;
pub const MAX_ARGON2_PARALLELISM: u32 = 4;

/// 连续失败阈值与退避表：5 次 -> 5s，6 次 -> 15s，7 次及以上 -> 60s。
pub const BACKOFF_THRESHOLD: u32 = 5;
pub const BACKOFF_STEP_5_SECS: u64 = 5;
pub const BACKOFF_STEP_6_SECS: u64 = 15;
pub const BACKOFF_STEP_7_SECS: u64 = 60;

const AAD_DOMAIN: &[u8] = b"anchor-vault/vault-envelope/aad/v1";
const AAD_V2_PREFIX: &str = "anchor-vault:envelope:v2";
const ENVELOPE_TMP_SUFFIX: &str = "tmp";

static ENVELOPE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static ENVELOPE_PATH_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

#[cfg(any(debug_assertions, test))]
pub const DEV_MIGRATION_PENDING_FILE: &str = "dev_migration.pending";

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)] // `Conflict` 仅在 debug/test 开发迁移路径构造。
pub enum EnvelopeError {
    #[error("信封文件不存在")]
    NotFound,
    #[error("信封读写失败: {0}")]
    Io(String),
    #[error("信封格式损坏: {0}")]
    Corrupt(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("信封已存在: {0}")]
    Conflict(String),
    #[error("参数非法: {0}")]
    InvalidArgument(String),
    #[error("强度校验失败: {0}")]
    ValidationFailed(String),
    #[error("金库正被另一进程或操作锁定: {0}")]
    Busy(String),
    #[error("助记词非法: {0}")]
    Mnemonic(#[from] bip39::Bip39Error),
}

impl EnvelopeError {
    fn io(context: &str, err: std::io::Error) -> Self {
        Self::Io(format!("{context}: {err}"))
    }

    fn corrupt(message: impl Into<String>) -> Self {
        Self::Corrupt(message.into())
    }
}

/// 持久化信封结构（`vault.envelope` 的 JSON 真源）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelope {
    pub version: u32,
    #[serde(
        default = "default_argon2_params",
        skip_serializing_if = "argon2_params_is_empty"
    )]
    pub argon2_params: Argon2Params,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kdf_salt_b64: String,
    pub hkdf_salt_b64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce_b64: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_slots: Vec<RecoverySlot>,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wrapped_root_key_b64: String,
    /// v2 金库 UUID v4；v1 信封缺省为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// 密钥代际；v1 缺省为 1，v2 必须 >= 1。
    #[serde(default = "default_generation")]
    pub generation: u64,
    /// v2 口令槽：独立盐/nonce/Argon2id 参数，包裹 `DbKey || ColdRootKey`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_slot: Option<EnvelopeV2Slot>,
    /// v2 恢复槽：24 词熵 + 独立盐/nonce/Argon2id 参数，包裹同一对密钥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_slot: Option<EnvelopeV2Slot>,
}

/// v2 双槽之一；密文字段在 `Debug` 中一律脱敏。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeV2Slot {
    pub kdf_salt_b64: String,
    pub nonce_b64: String,
    pub argon2_params: Argon2Params,
    pub wrapped_keys_b64: String,
}

impl std::fmt::Debug for EnvelopeV2Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeV2Slot")
            .field("kdf_salt_b64", &self.kdf_salt_b64)
            .field("nonce_b64", &self.nonce_b64)
            .field("argon2_params", &self.argon2_params)
            .field("wrapped_keys_b64", &"<redacted ciphertext>")
            .finish()
    }
}

fn default_generation() -> u64 {
    1
}

/// v2 槽解包结果；`legacy_aad` 为 `true` 时调用方必须自动升级信封 AAD。
pub struct OpenedV2Keys {
    pub keys: VaultMasterKeys,
    pub legacy_aad: bool,
}fn default_argon2_params() -> Argon2Params {
    Argon2Params {
        memory_kib: 0,
        iterations: 0,
        parallelism: 0,
    }
}

fn argon2_params_is_empty(params: &Argon2Params) -> bool {
    params.memory_kib == 0 && params.iterations == 0 && params.parallelism == 0
}

impl std::fmt::Debug for VaultEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEnvelope")
            .field("version", &self.version)
            .field("argon2_params", &self.argon2_params)
            .field("kdf_salt_b64", &self.kdf_salt_b64)
            .field("hkdf_salt_b64", &self.hkdf_salt_b64)
            .field("nonce_b64", &self.nonce_b64)
            .field("recovery_slots", &self.recovery_slots)
            .field("failed_attempts", &self.failed_attempts)
            .field("cooldown_until_ms", &self.cooldown_until_ms)
            .field("wrapped_root_key_b64", &"<redacted ciphertext>")
            .field("vault_id", &self.vault_id)
            .field("generation", &self.generation)
            .field("passphrase_slot", &self.passphrase_slot)
            .field("recovery_slot", &self.recovery_slot)
            .finish()
    }
}

impl VaultEnvelope {
    pub fn load(path: &Path) -> Result<Self, EnvelopeError> {
        let bytes = fs::read(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                EnvelopeError::NotFound
            } else {
                EnvelopeError::io(&format!("读取 {}", path.display()), err)
            }
        })?;
        let envelope: Self = serde_json::from_slice(&bytes)
            .map_err(|err| EnvelopeError::corrupt(format!("解析 vault.envelope 失败: {err}")))?;
        envelope.validate_shape()?;
        Ok(envelope)
    }

    #[allow(dead_code)] // 公开只读接缝，保留给调用方与测试。
    pub fn load_optional(path: &Path) -> Result<Option<Self>, EnvelopeError> {
        match Self::load(path) {
            Ok(envelope) => Ok(Some(envelope)),
            Err(EnvelopeError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// 主信封缺失/损坏时从同代 `.bak` 恢复；`.bak` 必须通过结构与 AAD 形状校验。
    #[allow(dead_code)] // 公开接缝；运行时在路径锁内使用 `_locked` 变体。
    pub fn load_with_recovery(path: &Path) -> Result<Self, EnvelopeError> {
        with_path_lock(path, || Self::load_with_recovery_locked(path))
    }

    pub(crate) fn load_with_recovery_locked(path: &Path) -> Result<Self, EnvelopeError> {
        match Self::load(path) {
            Ok(envelope) => Ok(envelope),
            Err(primary_err) => {
                let backup_path = backup_path(path);
                match Self::load(&backup_path).and_then(|envelope| {
                    if envelope.version == ENVELOPE_VERSION {
                        envelope.aad()?;
                    }
                    Ok(envelope)
                }) {
                    Ok(envelope) => Ok(envelope),
                    Err(EnvelopeError::NotFound) => Err(primary_err),
                    Err(backup_err) => Err(backup_err),
                }
            }
        }
    }

    #[allow(dead_code)] // 公开接缝；运行时在路径锁内使用 `_locked` 变体。
    pub fn load_optional_with_recovery(path: &Path) -> Result<Option<Self>, EnvelopeError> {
        with_path_lock(path, || Self::load_optional_with_recovery_locked(path))
    }

    pub(crate) fn load_optional_with_recovery_locked(
        path: &Path,
    ) -> Result<Option<Self>, EnvelopeError> {
        match Self::load_with_recovery_locked(path) {
            Ok(envelope) => Ok(Some(envelope)),
            Err(EnvelopeError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }

    /// 原子保存：唯一临时文件刷盘 -> 备份旧文件 -> 原子改名覆盖。
    ///
    /// 备份前提：当前主信封必须能通过 `Self::load` 的解析与形状校验。主信封
    /// 已损坏时绝不把坏文件覆盖到仍可能完好的 `.bak` 上。
    #[allow(dead_code)] // 公开接缝；运行时在既有路径锁内调用 `save_atomic_locked`。
    pub fn save_atomic(&self, path: &Path) -> Result<(), EnvelopeError> {
        with_path_lock(path, || self.save_atomic_locked(path))
    }

    /// 严格原子保存：**默认不信任**磁盘上的旧主信封。
    ///
    /// 未经调用方凭证确认（AEAD 可解封）的旧主信封绝不允许覆盖仍可能有效的
    /// `.bak`。需要把旧信封转入 `.bak` 的调用方必须使用
    /// [`Self::save_atomic_verified_locked`] 明确声明已验证。
    pub(crate) fn save_atomic_locked(&self, path: &Path) -> Result<(), EnvelopeError> {
        self.save_atomic_verified_locked(path, false)
    }

    /// 原子保存主信封；`previous_verified` 表示调用方已用真实凭证确认旧主信封
    /// 可完整解封，只有此时才允许把旧主信封复制进 `.bak`。
    ///
    /// 旧主信封不可解封或未经确认时：不触碰现有 `.bak`（避免用坏信封覆盖唯一
    /// 有效备份），并只在新主信封持久提交成功后补齐缺失/损坏的 `.bak`。
    pub(crate) fn save_atomic_verified_locked(
        &self,
        path: &Path,
        previous_verified: bool,
    ) -> Result<(), EnvelopeError> {
        self.validate_shape()?;
        let bytes = self.serialize_bytes()?;
        let backup_written = if previous_verified && path.is_file() {
            if Self::load(path).is_ok() {
                let previous = fs::read(path)
                    .map_err(|err| EnvelopeError::io("读取待备份 vault.envelope", err))?;
                write_atomic_synced(&backup_path(path), &previous)?;
                true
            } else {
                false
            }
        } else {
            false
        };
        write_atomic_synced(path, &bytes)?;
        if !backup_written {
            let backup = backup_path(path);
            if Self::load(&backup).is_err() {
                write_atomic_synced(&backup, &bytes)?;
            }
        }
        Ok(())
    }

    /// 凭证确认后的原子保存入口（运行时解锁/重包裹专用）。
    pub(crate) fn save_atomic_verified_with_passphrase_locked(
        &self,
        path: &Path,
        previous_passphrase: &[u8],
    ) -> Result<(), EnvelopeError> {
        let previous_verified = path.is_file()
            && Self::load(path)
                .map(|previous| {
                    previous
                        .open_master_keys_with_passphrase(previous_passphrase)
                        .is_ok()
                })
                .unwrap_or(false);
        self.save_atomic_verified_locked(path, previous_verified)
    }

    /// 仅提交主信封，不触碰 `.bak`（口令轮换专用：旧 `.bak` 必须先零覆写销毁）。
    pub(crate) fn save_primary_only_locked(&self, path: &Path) -> Result<(), EnvelopeError> {
        self.validate_shape()?;
        let bytes = self.serialize_bytes()?;
        write_atomic_synced(path, &bytes)
    }

    /// 仅写入同代 `.bak` 副本。
    pub(crate) fn save_backup_only_locked(&self, path: &Path) -> Result<(), EnvelopeError> {
        self.validate_shape()?;
        let bytes = self.serialize_bytes()?;
        write_atomic_synced(&backup_path(path), &bytes)
    }

    /// 写入纯密文 `.pending`：先做形状与「无明文字段」双重校验，再原子刷盘。
    pub fn save_pending_synced(&self, data_dir: &Path) -> Result<(), EnvelopeError> {
        self.validate_shape()?;
        self.assert_no_plaintext_secret_fields()?;
        let bytes = self.serialize_bytes()?;
        write_atomic_synced(&pending_envelope_path(data_dir), &bytes)
    }

    pub fn load_pending(data_dir: &Path) -> Result<Option<Self>, EnvelopeError> {
        let path = pending_envelope_path(data_dir);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(EnvelopeError::io(&format!("读取 {}", path.display()), err)),
        };
        let envelope: Self = serde_json::from_slice(&bytes)
            .map_err(|err| EnvelopeError::corrupt(format!("解析 .pending 信封失败: {err}")))?;
        envelope.validate_shape()?;
        envelope.assert_no_plaintext_secret_fields()?;
        Ok(Some(envelope))
    }

    pub fn remove_pending_synced(data_dir: &Path) -> Result<(), EnvelopeError> {
        let path = pending_envelope_path(data_dir);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(EnvelopeError::io(&format!("删除 {}", path.display()), err)),
        }
        sync_parent_directory(&path)
    }

    /// 关联函数别名，方便调用方统一以 `VaultEnvelope::` 前缀寻址。
    pub fn pending_envelope_path(data_dir: &Path) -> PathBuf {
        crate::core::storage::envelope::pending_envelope_path(data_dir)
    }

    /// 关联函数别名；语义与模块级 `write_atomic_synced` 完全一致。
    pub fn write_atomic_synced(path: &Path, bytes: &[u8]) -> Result<(), EnvelopeError> {
        crate::core::storage::envelope::write_atomic_synced(path, bytes)
    }

    fn assert_no_plaintext_secret_fields(&self) -> Result<(), EnvelopeError> {
        let value = serde_json::to_value(self)
            .map_err(|err| EnvelopeError::corrupt(format!("检查 .pending 字段失败: {err}")))?;
        if json_contains_forbidden_secret_field(&value) {
            return Err(EnvelopeError::InvalidArgument(
                ".pending 信封禁止包含明文密钥/助记词字段".to_string(),
            ));
        }
        Ok(())
    }

    fn serialize_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| EnvelopeError::corrupt(format!("序列化 vault.envelope 失败: {err}")))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn validate_shape(&self) -> Result<(), EnvelopeError> {
        match self.version {
            ENVELOPE_VERSION => self.validate_v1_shape(),
            ENVELOPE_VERSION_V2 => self.validate_v2_shape(),
            other => Err(EnvelopeError::corrupt(format!(
                "不支持的 vault.envelope 版本: {other}"
            ))),
        }
    }

    fn validate_v1_shape(&self) -> Result<(), EnvelopeError> {
        if self.argon2_params.memory_kib == 0 || self.argon2_params.iterations == 0 {
            return Err(EnvelopeError::corrupt("argon2_params 非法"));
        }
        // 只校验长度，不校验生产下限：旧信封必须在任何宿主上仍可解锁。
        self.kdf_salt()?;
        self.hkdf_salt()?;
        self.nonce()?;
        let wrapped = base64_decode(&self.wrapped_root_key_b64)?;
        if wrapped.len() != KEY_LEN + TAG_LEN {
            return Err(EnvelopeError::corrupt(format!(
                "wrapped_root_key 长度非法: {}",
                wrapped.len()
            )));
        }
        Ok(())
    }

    fn validate_v2_shape(&self) -> Result<(), EnvelopeError> {
        let vault_id = self
            .vault_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 vault_id"))?;
        if !is_uuid_v4(vault_id) {
            return Err(EnvelopeError::corrupt("v2 信封 vault_id 必须是 UUID v4"));
        }
        if self.generation < 1 {
            return Err(EnvelopeError::corrupt("v2 信封 generation 必须 >= 1"));
        }
        self.hkdf_salt()?;
        let passphrase_slot = self
            .passphrase_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 passphrase_slot"))?;
        Self::validate_v2_slot(passphrase_slot, "passphrase")?;
        if let Some(recovery_slot) = self.recovery_slot.as_ref() {
            Self::validate_v2_slot(recovery_slot, "recovery")?;
        }
        Ok(())
    }

    fn validate_v2_slot(slot: &EnvelopeV2Slot, kind: &str) -> Result<(), EnvelopeError> {
        decode_fixed::<SALT_LEN>(&slot.kdf_salt_b64, &format!("{kind}.kdf_salt"))?;
        decode_fixed::<NONCE_LEN>(&slot.nonce_b64, &format!("{kind}.nonce"))?;
        if slot.argon2_params.memory_kib == 0
            || slot.argon2_params.iterations == 0
            || slot.argon2_params.parallelism == 0
        {
            return Err(EnvelopeError::corrupt(format!(
                "{kind}.argon2_params 非法"
            )));
        }
        Params::new(
            slot.argon2_params.memory_kib,
            slot.argon2_params.iterations,
            slot.argon2_params.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|err| EnvelopeError::corrupt(format!("{kind}.argon2_params 非法: {err}")))?;
        let wrapped = base64_decode(&slot.wrapped_keys_b64)?;
        if wrapped.len() != KEY_LEN * 2 + TAG_LEN {
            return Err(EnvelopeError::corrupt(format!(
                "{kind}.wrapped_keys 长度非法: {}",
                wrapped.len()
            )));
        }
        Ok(())
    }

    pub fn kdf_salt(&self) -> Result<[u8; SALT_LEN], EnvelopeError> {
        decode_fixed::<SALT_LEN>(&self.kdf_salt_b64, "kdf_salt")
    }

    pub fn hkdf_salt(&self) -> Result<[u8; SALT_LEN], EnvelopeError> {
        decode_fixed::<SALT_LEN>(&self.hkdf_salt_b64, "hkdf_salt")
    }

    pub fn nonce(&self) -> Result<[u8; NONCE_LEN], EnvelopeError> {
        decode_fixed::<NONCE_LEN>(&self.nonce_b64, "nonce")
    }

    /// 不可变头部 AAD。可变失败计数故意不参与，避免“记一次失败就解不开”。
    pub fn aad(&self) -> Result<Vec<u8>, EnvelopeError> {
        let kdf_salt = self.kdf_salt()?;
        let hkdf_salt = self.hkdf_salt()?;
        let nonce = self.nonce()?;
        Ok(canonical_aad(
            self.version,
            &self.argon2_params,
            &kdf_salt,
            &hkdf_salt,
            &nonce,
            &self.recovery_slots,
        ))
    }

    /// 使用信封中持久化的 Argon2id 参数逐字派生 KEK（绝不接受外部默认值覆盖）。
    pub fn derive_kek(&self, passphrase: &[u8]) -> Result<MasterKey, EnvelopeError> {
        let salt = self.kdf_salt()?;
        let kek = crypto::derive_master_key(
            passphrase,
            &salt,
            self.argon2_params.memory_kib,
            self.argon2_params.iterations,
            self.argon2_params.parallelism,
        )?;
        Ok(kek)
    }

    /// 解锁：KEK + AAD + 显式 nonce 解包 RootKey。
    pub fn open_root_key(&self, passphrase: &[u8]) -> Result<MasterKey, EnvelopeError> {
        let kek = self.derive_kek(passphrase)?;
        let nonce = self.nonce()?;
        let aad = self.aad()?;
        let wrapped = base64_decode(&self.wrapped_root_key_b64)?;
        let plaintext = Zeroizing::new(crypto::open_with_nonce(
            kek.as_bytes(),
            &aad,
            &nonce,
            &wrapped,
        )?);
        MasterKey::from_slice(plaintext.as_slice()).map_err(EnvelopeError::Crypto)
    }

    pub fn recovery_slot_kinds(&self) -> Vec<String> {
        if self.version == ENVELOPE_VERSION_V2 {
            return if self.recovery_slot.is_some() {
                vec!["bip39_24".to_string()]
            } else {
                Vec::new()
            };
        }
        self.recovery_slots
            .iter()
            .map(|slot| slot.kind.clone())
            .collect()
    }

    /// 当前仍生效的冷却剩余秒数（向上取整）；冷却已过返回 `None`。
    pub fn active_cooldown_secs(&self, now_ms: i64) -> Option<u64> {
        match self.cooldown_until_ms {
            Some(until) if until > now_ms => {
                Some(((until - now_ms) as u64).div_ceil(1_000))
            }
            _ => None,
        }
    }

    /// 记录一次失败并写入指数退避冷却窗口。AAD 不含这些字段，因此可安全落盘。
    pub fn record_failure(&mut self, now_ms: i64) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        self.cooldown_until_ms = backoff_secs(self.failed_attempts)
            .map(|secs| now_ms.saturating_add((secs as i64).saturating_mul(1_000)));
    }

    pub fn clear_failures(&mut self) {
        self.failed_attempts = 0;
        self.cooldown_until_ms = None;
    }

    /// 仅重包裹 RootKey：保留 `argon2_params` 与 `hkdf_salt`，刷新 `kdf_salt` / `nonce`。
    ///
    /// 绝不触碰 `vault.db` 或冷块：SQLCipher 连接与 ColdStore 子密钥完全不变。
    pub fn rewrap(
        &self,
        root_key: &MasterKey,
        new_passphrase: &[u8],
    ) -> Result<Self, EnvelopeError> {
        let kdf_salt = crypto::random_bytes::<SALT_LEN>()?;
        let nonce = crypto::random_bytes::<NONCE_LEN>()?;
        let hkdf_salt = self.hkdf_salt()?;
        let mut next = Self::build_with_components(
            new_passphrase,
            self.argon2_params,
            &kdf_salt,
            &hkdf_salt,
            &nonce,
            &self.recovery_slots,
            root_key,
        )?;
        next.clear_failures();
        next.verify(new_passphrase, root_key)?;
        Ok(next)
    }

    /// v2 生产锻造：双槽共同包裹 `DbKey || ColdRootKey`，强制生产 Argon2id 参数。
    #[allow(clippy::too_many_arguments)]
    pub fn forge_v2(
        passphrase: &[u8],
        recovery_words: Option<&[&str]>,
        params: Argon2Params,
        keys: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        generation: u64,
        vault_id: Option<String>,
    ) -> Result<Self, EnvelopeError> {
        validate_production_params(&params)?;
        Self::forge_v2_inner(
            passphrase,
            recovery_words,
            params,
            keys,
            hkdf_salt,
            generation,
            vault_id,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn forge_v2_with_test_params(
        passphrase: &[u8],
        recovery_words: Option<&[&str]>,
        params: Argon2Params,
        keys: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        generation: u64,
        vault_id: Option<String>,
    ) -> Result<Self, EnvelopeError> {
        Self::forge_v2_inner(
            passphrase,
            recovery_words,
            params,
            keys,
            hkdf_salt,
            generation,
            vault_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forge_v2_inner(
        passphrase: &[u8],
        recovery_words: Option<&[&str]>,
        params: Argon2Params,
        keys: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        generation: u64,
        vault_id: Option<String>,
    ) -> Result<Self, EnvelopeError> {
        if generation < 1 {
            return Err(EnvelopeError::InvalidArgument(
                "v2 信封 generation 必须 >= 1".to_string(),
            ));
        }
        let vault_id = match vault_id {
            Some(value) => {
                let trimmed = value.trim();
                if !is_uuid_v4(trimmed) {
                    return Err(EnvelopeError::InvalidArgument(
                        "v2 信封 vault_id 必须是 UUID v4".to_string(),
                    ));
                }
                trimmed.to_string()
            }
            None => generate_uuid_v4()?,
        };

        let pair = keys.encode_pair_bytes();
        let has_recovery_slot = recovery_words.is_some();
        let passphrase_slot = Self::build_v2_slot(
            passphrase,
            &pair[..],
            params,
            &vault_id,
            generation,
            hkdf_salt,
            has_recovery_slot,
            "passphrase",
        )?;
        let recovery_slot = match recovery_words {
            Some(words) => {
                let entropy = bip39::mnemonic_24_to_entropy(words)?;
                Some(Self::build_v2_slot(
                    entropy.as_slice(),
                    &pair[..],
                    params,
                    &vault_id,
                    generation,
                    hkdf_salt,
                    true,
                    "recovery",
                )?)
            }
            None => None,
        };

        Ok(Self {
            version: ENVELOPE_VERSION_V2,
            argon2_params: params,
            kdf_salt_b64: String::new(),
            hkdf_salt_b64: base64_encode(hkdf_salt),
            nonce_b64: String::new(),
            recovery_slots: Vec::new(),
            failed_attempts: 0,
            cooldown_until_ms: None,
            wrapped_root_key_b64: String::new(),
            vault_id: Some(vault_id),
            generation,
            passphrase_slot: Some(passphrase_slot),
            recovery_slot,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_v2_slot(
        kdf_material: &[u8],
        plaintext: &[u8],
        params: Argon2Params,
        vault_id: &str,
        generation: u64,
        hkdf_salt: &[u8; SALT_LEN],
        has_recovery_slot: bool,
        kind: &str,
    ) -> Result<EnvelopeV2Slot, EnvelopeError> {
        let kdf_salt = crypto::random_bytes::<SALT_LEN>()?;
        let nonce = crypto::random_bytes::<NONCE_LEN>()?;
        let kek = crypto::derive_master_key(
            kdf_material,
            &kdf_salt,
            params.memory_kib,
            params.iterations,
            params.parallelism,
        )?;
        let aad = v2_aad(vault_id, generation, kind, hkdf_salt, has_recovery_slot);
        let wrapped = Zeroizing::new(crypto::seal_with_nonce(
            kek.as_bytes(),
            &aad,
            &nonce,
            plaintext,
        )?);
        Ok(EnvelopeV2Slot {
            kdf_salt_b64: base64_encode(&kdf_salt),
            nonce_b64: base64_encode(&nonce),
            argon2_params: params,
            wrapped_keys_b64: base64_encode(&wrapped[..]),
        })
    }

    /// 统一解锁入口：v1 走 `open_root_key` 映射；v2 解包口令槽 64 字节密钥对。
    pub fn open_master_keys_with_passphrase(
        &self,
        passphrase: &[u8],
    ) -> Result<VaultMasterKeys, EnvelopeError> {
        match self.version {
            ENVELOPE_VERSION => {
                let root_key = self.open_root_key(passphrase)?;
                let hkdf_salt = self.hkdf_salt()?;
                VaultMasterKeys::from_v1_root_key(&root_key, &hkdf_salt)
                    .map_err(EnvelopeError::Crypto)
            }
            ENVELOPE_VERSION_V2 => {
                let slot = self
                    .passphrase_slot
                    .as_ref()
                    .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 passphrase_slot"))?;
                self.open_v2_slot(slot, "passphrase", passphrase)
                    .map(|opened| opened.keys)
            }
            other => Err(EnvelopeError::InvalidArgument(format!(
                "不支持的信封版本: {other}"
            ))),
        }
    }

    /// v2 恢复槽解锁：24 词 -> 32 字节熵 -> 独立盐 Argon2id -> 解包同一密钥对。
    pub fn open_master_keys_with_recovery(
        &self,
        words: &[&str],
    ) -> Result<VaultMasterKeys, EnvelopeError> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(EnvelopeError::InvalidArgument(
                "v1 信封不支持恢复槽".to_string(),
            ));
        }
        let slot = self
            .recovery_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封未配置恢复槽"))?;
        let entropy = bip39::mnemonic_24_to_entropy(words)?;
        self.open_v2_slot(slot, "recovery", entropy.as_slice())
            .map(|opened| opened.keys)
    }

    /// 口令解锁详细结果：`legacy_aad` 表示解密依赖历史未绑定 AAD，调用方必须
    /// 在解锁成功后立即重包裹升级为绑定 `hkdf_salt` 与槽配置的新 AAD。
    pub fn open_master_keys_with_passphrase_detailed(
        &self,
        passphrase: &[u8],
    ) -> Result<OpenedV2Keys, EnvelopeError> {
        match self.version {
            ENVELOPE_VERSION => {
                let root_key = self.open_root_key(passphrase)?;
                let hkdf_salt = self.hkdf_salt()?;
                Ok(OpenedV2Keys {
                    keys: VaultMasterKeys::from_v1_root_key(&root_key, &hkdf_salt)
                        .map_err(EnvelopeError::Crypto)?,
                    legacy_aad: false,
                })
            }
            ENVELOPE_VERSION_V2 => {
                let slot = self
                    .passphrase_slot
                    .as_ref()
                    .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 passphrase_slot"))?;
                self.open_v2_slot(slot, "passphrase", passphrase)
            }
            other => Err(EnvelopeError::InvalidArgument(format!(
                "不支持的信封版本: {other}"
            ))),
        }
    }

    /// 24 词解锁详细结果（含历史 AAD 升级标记）。
    pub fn open_master_keys_with_recovery_detailed(
        &self,
        words: &[&str],
    ) -> Result<OpenedV2Keys, EnvelopeError> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(EnvelopeError::InvalidArgument(
                "v1 信封不支持恢复槽".to_string(),
            ));
        }
        let slot = self
            .recovery_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封未配置恢复槽"))?;
        let entropy = bip39::mnemonic_24_to_entropy(words)?;
        self.open_v2_slot(slot, "recovery", entropy.as_slice())
    }

    /// 仅升级口令槽 AAD（保留恢复槽原样）；用于历史 v2 信封解锁后的自动迁移。
    pub fn upgrade_passphrase_slot_aad(
        &self,
        keys: &VaultMasterKeys,
        passphrase: &[u8],
    ) -> Result<Self, EnvelopeError> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(EnvelopeError::InvalidArgument(
                "仅 v2 信封支持 AAD 升级".to_string(),
            ));
        }
        let vault_id = self
            .vault_id
            .clone()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 vault_id"))?;
        let hkdf_salt = self.hkdf_salt()?;
        let params = self
            .passphrase_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 passphrase_slot"))?
            .argon2_params;
        let pair = keys.encode_pair_bytes();
        let slot = Self::build_v2_slot(
            passphrase,
            &pair[..],
            params,
            &vault_id,
            self.generation,
            &hkdf_salt,
            self.recovery_slot.is_some(),
            "passphrase",
        )?;
        let mut next = self.clone();
        next.passphrase_slot = Some(slot);
        let opened = next.open_master_keys_with_passphrase_detailed(passphrase)?;
        if opened.legacy_aad || opened.keys.encode_pair_bytes()[..] != pair[..] {
            return Err(EnvelopeError::corrupt("v2 AAD 升级后自检失败"));
        }
        Ok(next)
    }

    /// 仅升级恢复槽 AAD（保留口令槽原样）；用于 24 词解锁历史 v2 信封后的自动迁移。
    pub fn upgrade_recovery_slot_aad(
        &self,
        keys: &VaultMasterKeys,
        words: &[&str],
    ) -> Result<Self, EnvelopeError> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(EnvelopeError::InvalidArgument(
                "仅 v2 信封支持 AAD 升级".to_string(),
            ));
        }
        let recovery_slot = self
            .recovery_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封未配置恢复槽"))?;
        let vault_id = self
            .vault_id
            .clone()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 vault_id"))?;
        let hkdf_salt = self.hkdf_salt()?;
        let entropy = bip39::mnemonic_24_to_entropy(words)?;
        let pair = keys.encode_pair_bytes();
        let slot = Self::build_v2_slot(
            entropy.as_slice(),
            &pair[..],
            recovery_slot.argon2_params,
            &vault_id,
            self.generation,
            &hkdf_salt,
            true,
            "recovery",
        )?;
        let mut next = self.clone();
        next.recovery_slot = Some(slot);
        let opened = next.open_master_keys_with_recovery_detailed(words)?;
        if opened.legacy_aad || opened.keys.encode_pair_bytes()[..] != pair[..] {
            return Err(EnvelopeError::corrupt("v2 AAD 升级后自检失败"));
        }
        Ok(next)
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.version == ENVELOPE_VERSION_V2 && self.recovery_slot.is_some()
    }

    fn open_v2_slot(
        &self,
        slot: &EnvelopeV2Slot,
        kind: &str,
        kdf_material: &[u8],
    ) -> Result<OpenedV2Keys, EnvelopeError> {
        let vault_id = self
            .vault_id
            .as_deref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 vault_id"))?;
        let kdf_salt =
            decode_fixed::<SALT_LEN>(&slot.kdf_salt_b64, &format!("{kind}.kdf_salt"))?;
        let nonce = decode_fixed::<NONCE_LEN>(&slot.nonce_b64, &format!("{kind}.nonce"))?;
        let wrapped = base64_decode(&slot.wrapped_keys_b64)?;
        if wrapped.len() != KEY_LEN * 2 + TAG_LEN {
            return Err(EnvelopeError::corrupt(format!(
                "{kind}.wrapped_keys 长度非法: {}",
                wrapped.len()
            )));
        }
        let kek = crypto::derive_master_key(
            kdf_material,
            &kdf_salt,
            slot.argon2_params.memory_kib,
            slot.argon2_params.iterations,
            slot.argon2_params.parallelism,
        )?;
        let hkdf_salt = self.hkdf_salt()?;
        let has_recovery_slot = self.recovery_slot.is_some();
        let aad = v2_aad(
            vault_id,
            self.generation,
            kind,
            &hkdf_salt,
            has_recovery_slot,
        );
        let (plaintext, legacy_aad) = match crypto::open_with_nonce(
            kek.as_bytes(),
            &aad,
            &nonce,
            &wrapped,
        ) {
            Ok(plaintext) => (Zeroizing::new(plaintext), false),
            Err(_) => {
                // 受控历史兼容：仅当新绑定 AAD 解封失败时才尝试旧版 v2 AAD；
                // 成功解密仍受 XChaCha20-Poly1305 认证，不降低任何安全强度。
                let legacy = v2_aad_legacy(vault_id, self.generation, kind);
                (
                    Zeroizing::new(crypto::open_with_nonce(
                        kek.as_bytes(),
                        &legacy,
                        &nonce,
                        &wrapped,
                    )?),
                    true,
                )
            }
        };
        Ok(OpenedV2Keys {
            keys: VaultMasterKeys::decode_pair_bytes(&plaintext[..])
                .map_err(EnvelopeError::Crypto)?,
            legacy_aad,
        })
    }

    /// v2 重包裹：保留 `vault_id` / `hkdf_salt` / Argon2id 参数，刷新双槽盐与 nonce。
    pub fn rewrap_v2(
        &self,
        keys: &VaultMasterKeys,
        new_passphrase: &[u8],
        new_recovery_words: Option<&[&str]>,
        new_generation: u64,
    ) -> Result<Self, EnvelopeError> {
        if self.version != ENVELOPE_VERSION_V2 {
            return Err(EnvelopeError::InvalidArgument(
                "仅 v2 信封支持 rewrap_v2".to_string(),
            ));
        }
        if new_generation < 1 {
            return Err(EnvelopeError::InvalidArgument(
                "new_generation 必须 >= 1".to_string(),
            ));
        }
        let vault_id = self
            .vault_id
            .clone()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 vault_id"))?;
        let hkdf_salt = self.hkdf_salt()?;
        let params = self
            .passphrase_slot
            .as_ref()
            .ok_or_else(|| EnvelopeError::corrupt("v2 信封缺少 passphrase_slot"))?
            .argon2_params;
        let next = Self::forge_v2_inner(
            new_passphrase,
            new_recovery_words,
            params,
            keys,
            &hkdf_salt,
            new_generation,
            Some(vault_id),
        )?;

        let opened = next.open_master_keys_with_passphrase(new_passphrase)?;
        let expected = keys.encode_pair_bytes();
        if opened.encode_pair_bytes()[..] != expected[..] {
            return Err(EnvelopeError::corrupt("v2 重包裹后主密钥不一致"));
        }
        if let Some(words) = new_recovery_words {
            let recovered = next.open_master_keys_with_recovery(words)?;
            if recovered.encode_pair_bytes()[..] != expected[..] {
                return Err(EnvelopeError::corrupt("v2 重包裹后恢复槽密钥不一致"));
            }
        }
        Ok(next)
    }

    fn verify(&self, passphrase: &[u8], expected: &MasterKey) -> Result<(), EnvelopeError> {
        let root = self.open_root_key(passphrase)?;
        if root.as_bytes() != expected.as_bytes() {
            return Err(EnvelopeError::corrupt("信封重包裹后 RootKey 不一致"));
        }
        Ok(())
    }

    /// 生产锻造：强制 CH-14 最低 Argon2id 参数。
    pub fn forge(
        passphrase: &[u8],
        params: Argon2Params,
        recovery_slots: &[RecoverySlot],
        root_key: &MasterKey,
    ) -> Result<Self, EnvelopeError> {
        validate_production_params(&params)?;
        let kdf_salt = crypto::random_bytes::<SALT_LEN>()?;
        let hkdf_salt = crypto::random_bytes::<SALT_LEN>()?;
        let nonce = crypto::random_bytes::<NONCE_LEN>()?;
        let envelope = Self::build_with_components(
            passphrase,
            params,
            &kdf_salt,
            &hkdf_salt,
            &nonce,
            recovery_slots,
            root_key,
        )?;
        envelope.verify(passphrase, root_key)?;
        Ok(envelope)
    }

    fn build_with_components(
        passphrase: &[u8],
        params: Argon2Params,
        kdf_salt: &[u8; SALT_LEN],
        hkdf_salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
        recovery_slots: &[RecoverySlot],
        root_key: &MasterKey,
    ) -> Result<Self, EnvelopeError> {
        let mut envelope = Self {
            version: ENVELOPE_VERSION,
            argon2_params: params,
            kdf_salt_b64: base64_encode(kdf_salt),
            hkdf_salt_b64: base64_encode(hkdf_salt),
            nonce_b64: base64_encode(nonce),
            recovery_slots: recovery_slots.to_vec(),
            failed_attempts: 0,
            cooldown_until_ms: None,
            wrapped_root_key_b64: String::new(),
            vault_id: None,
            generation: default_generation(),
            passphrase_slot: None,
            recovery_slot: None,
        };
        let aad = envelope.aad()?;
        let kek = envelope.derive_kek(passphrase)?;
        let wrapped = crypto::seal_with_nonce(
            kek.as_bytes(),
            &aad,
            nonce,
            root_key.as_bytes(),
        )?;
        envelope.wrapped_root_key_b64 = base64_encode(&wrapped);
        Ok(envelope)
    }
}

/// 生产参数下限校验（仅用于 forge / migration，不用于 unlock）。
pub fn validate_production_params(params: &Argon2Params) -> Result<(), EnvelopeError> {
    if params.memory_kib < MIN_ARGON2_MEMORY_KIB {
        return Err(EnvelopeError::ValidationFailed(format!(
            "Argon2id memory_kib 不得低于 {MIN_ARGON2_MEMORY_KIB}"
        )));
    }
    if params.iterations < MIN_ARGON2_ITERATIONS {
        return Err(EnvelopeError::ValidationFailed(format!(
            "Argon2id iterations 不得低于 {MIN_ARGON2_ITERATIONS}"
        )));
    }
    if params.parallelism == 0 || params.parallelism > MAX_ARGON2_PARALLELISM {
        return Err(EnvelopeError::ValidationFailed(format!(
            "Argon2id parallelism 必须在 1..={MAX_ARGON2_PARALLELISM}"
        )));
    }
    Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| EnvelopeError::InvalidArgument(format!("Argon2id 参数非法: {err}")))?;
    Ok(())
}

pub fn backoff_secs(failed_attempts: u32) -> Option<u64> {
    match failed_attempts {
        n if n < BACKOFF_THRESHOLD => None,
        5 => Some(BACKOFF_STEP_5_SECS),
        6 => Some(BACKOFF_STEP_6_SECS),
        _ => Some(BACKOFF_STEP_7_SECS),
    }
}

// ---------------------------------------------------------------------------
// 开发态密钥迁移（仅 debug/test 编译；Release 二进制零残留）
// ---------------------------------------------------------------------------

#[cfg(any(debug_assertions, test))]
pub fn legacy_dev_material(
    data_dir: &Path,
) -> Result<(MasterKey, [u8; SALT_LEN]), EnvelopeError> {
    use crate::core::storage::keys::{DEV_MASTER_FILE, KDF_SALT_FILE};
    use zeroize::Zeroize;

    let master_path = data_dir.join(DEV_MASTER_FILE);
    let salt_path = data_dir.join(KDF_SALT_FILE);
    let mut master_bytes = fs::read(&master_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            EnvelopeError::NotFound
        } else {
            EnvelopeError::io(&format!("读取 {}", master_path.display()), err)
        }
    })?;
    if master_bytes.len() != KEY_LEN {
        master_bytes.zeroize();
        return Err(EnvelopeError::corrupt(format!(
            "{} 期望 {KEY_LEN} 字节，实际 {} 字节",
            master_path.display(),
            master_bytes.len()
        )));
    }
    let mut master = [0u8; KEY_LEN];
    master.copy_from_slice(&master_bytes);
    master_bytes.zeroize();
    let mut salt_bytes = fs::read(&salt_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            EnvelopeError::NotFound
        } else {
            EnvelopeError::io(&format!("读取 {}", salt_path.display()), err)
        }
    })?;
    if salt_bytes.len() != SALT_LEN {
        salt_bytes.zeroize();
        return Err(EnvelopeError::corrupt(format!(
            "{} 期望 {SALT_LEN} 字节，实际 {} 字节",
            salt_path.display(),
            salt_bytes.len()
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&salt_bytes);
    salt_bytes.zeroize();
    Ok((MasterKey::from_bytes(master), salt))
}

/// 把旧 `vault.master` 包成 RootKey，并保留旧 `vault.kdf-salt` 作为 `hkdf_salt`。
#[cfg(any(debug_assertions, test))]
pub fn forge_from_dev(
    data_dir: &Path,
    passphrase: &[u8],
    params: Argon2Params,
    recovery_slots: &[RecoverySlot],
) -> Result<VaultEnvelope, EnvelopeError> {
    validate_production_params(&params)?;
    let envelope_path = data_dir.join(ENVELOPE_FILE);
    if envelope_path.is_file() {
        return Err(EnvelopeError::Conflict(
            "vault.envelope 已存在，禁止重复迁移".to_string(),
        ));
    }
    let (legacy_root, legacy_salt) = legacy_dev_material(data_dir)?;
    let kdf_salt = crypto::random_bytes::<SALT_LEN>()?;
    let nonce = crypto::random_bytes::<NONCE_LEN>()?;
    let envelope = VaultEnvelope::build_with_components(
        passphrase,
        params,
        &kdf_salt,
        &legacy_salt,
        &nonce,
        recovery_slots,
        &legacy_root,
    )?;
    envelope.verify(passphrase, &legacy_root)?;
    Ok(envelope)
}

/// 零覆盖并删除旧开发态密钥文件。仅在迁移验证全部通过后调用。
#[cfg(any(debug_assertions, test))]
pub fn destroy_legacy_dev_material(data_dir: &Path) -> Result<(), EnvelopeError> {
    use crate::core::storage::keys::{DEV_MASTER_FILE, KDF_SALT_FILE};

    for (name, minimum_len) in [(DEV_MASTER_FILE, KEY_LEN), (KDF_SALT_FILE, SALT_LEN)] {
        zero_overwrite_remove(&data_dir.join(name), minimum_len)?;
    }
    let master_path = data_dir.join(DEV_MASTER_FILE);
    let salt_path = data_dir.join(KDF_SALT_FILE);
    if master_path.exists() || salt_path.exists() {
        return Err(EnvelopeError::Io(
            "开发态遗留密钥未彻底零覆盖删除".to_string(),
        ));
    }
    Ok(())
}

#[cfg(any(debug_assertions, test))]
pub fn dev_migration_pending(data_dir: &Path) -> bool {
    data_dir.join(DEV_MIGRATION_PENDING_FILE).exists()
}

#[cfg(any(debug_assertions, test))]
pub fn legacy_dev_material_present(data_dir: &Path) -> bool {
    use crate::core::storage::keys::{DEV_MASTER_FILE, KDF_SALT_FILE};
    data_dir.join(DEV_MASTER_FILE).exists() || data_dir.join(KDF_SALT_FILE).exists()
}

#[cfg(any(debug_assertions, test))]
pub fn write_dev_migration_marker(data_dir: &Path) -> Result<(), EnvelopeError> {
    fs::create_dir_all(data_dir)
        .map_err(|err| EnvelopeError::io(&format!("创建目录 {}", data_dir.display()), err))?;
    let path = data_dir.join(DEV_MIGRATION_PENDING_FILE);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)
        .map_err(|err| EnvelopeError::io(&format!("创建 {}", path.display()), err))?;
    file.write_all(b"pending\n")
        .map_err(|err| EnvelopeError::io(&format!("写入 {}", path.display()), err))?;
    file.sync_all()
        .map_err(|err| EnvelopeError::io(&format!("刷盘 {}", path.display()), err))
}

#[cfg(any(debug_assertions, test))]
pub fn clear_dev_migration_marker(data_dir: &Path) -> Result<(), EnvelopeError> {
    let path = data_dir.join(DEV_MIGRATION_PENDING_FILE);
    if path.exists() {
        fs::remove_file(&path)
            .map_err(|err| EnvelopeError::io(&format!("删除 {}", path.display()), err))?;
    }
    if path.exists() {
        return Err(EnvelopeError::Io(format!(
            "{} 删除后仍然存在",
            path.display()
        )));
    }
    Ok(())
}

/// 测试专用：允许以低成本 Argon2id 参数构造信封，避免 CI 反复支付
/// 64 MiB 派生成本；生产 forge / migration 始终走 `forge` 的生产参数校验。
#[cfg(test)]
pub(crate) fn forge_with_test_params(
    passphrase: &[u8],
    params: Argon2Params,
    recovery_slots: &[RecoverySlot],
    root_key: &MasterKey,
) -> Result<VaultEnvelope, EnvelopeError> {
    let kdf_salt = crypto::random_bytes::<SALT_LEN>()?;
    let hkdf_salt = crypto::random_bytes::<SALT_LEN>()?;
    let nonce = crypto::random_bytes::<NONCE_LEN>()?;
    let envelope = VaultEnvelope::build_with_components(
        passphrase,
        params,
        &kdf_salt,
        &hkdf_salt,
        &nonce,
        recovery_slots,
        root_key,
    )?;
    envelope.verify(passphrase, root_key)?;
    Ok(envelope)
}

// ---------------------------------------------------------------------------
// 内部辅助：AAD / base64 / 文件权限
// ---------------------------------------------------------------------------

fn v2_aad(
    vault_id: &str,
    generation: u64,
    slot_kind: &str,
    hkdf_salt: &[u8],
    has_recovery_slot: bool,
) -> Vec<u8> {
    format!(
        "{AAD_V2_PREFIX}:{vault_id}:{generation}:{slot_kind}:{}:{}",
        crypto::hex_encode(hkdf_salt),
        if has_recovery_slot { 1 } else { 0 }
    )
    .into_bytes()
}

/// 历史 v2 AAD（未绑定 `hkdf_salt` 与槽配置）：仅允许受控读取 + 自动升级。
fn v2_aad_legacy(vault_id: &str, generation: u64, slot_kind: &str) -> Vec<u8> {
    format!("{AAD_V2_PREFIX}:{vault_id}:{generation}:{slot_kind}").into_bytes()
}

fn generate_uuid_v4() -> Result<String, EnvelopeError> {
    let mut bytes = crypto::random_bytes::<16>()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = crypto::hex_encode(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn is_uuid_v4(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    bytes[14] == b'4'
        && matches!(
            bytes[19].to_ascii_lowercase(),
            b'8' | b'9' | b'a' | b'b'
        )
}

fn canonical_aad(
    version: u32,
    params: &Argon2Params,
    kdf_salt: &[u8],
    hkdf_salt: &[u8],
    nonce: &[u8],
    recovery_slots: &[RecoverySlot],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        AAD_DOMAIN.len() + 16 + kdf_salt.len() + hkdf_salt.len() + nonce.len() + 32,
    );
    out.extend_from_slice(AAD_DOMAIN);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&params.memory_kib.to_le_bytes());
    out.extend_from_slice(&params.iterations.to_le_bytes());
    out.extend_from_slice(&params.parallelism.to_le_bytes());
    for part in [kdf_salt, hkdf_salt, nonce] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&(recovery_slots.len() as u32).to_le_bytes());
    for slot in recovery_slots {
        for part in [slot.slot_id.as_bytes(), slot.kind.as_bytes()] {
            out.extend_from_slice(&(part.len() as u32).to_le_bytes());
            out.extend_from_slice(part);
        }
        out.push(u8::from(slot.enabled));
        match &slot.wrapped_root_key_b64 {
            Some(value) => {
                out.push(1);
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value.as_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

fn decode_fixed<const N: usize>(value: &str, field: &str) -> Result<[u8; N], EnvelopeError> {
    let bytes = base64_decode(value)?;
    if bytes.len() != N {
        return Err(EnvelopeError::corrupt(format!(
            "{field} 期望 {N} 字节，实际 {} 字节",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 小型 std RFC 4648 base64（标准字母表 + `=` 填充），避免新增依赖。
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let packed = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((packed >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((packed >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((packed >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(packed & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, EnvelopeError> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(EnvelopeError::corrupt("base64 长度必须是 4 的整数倍"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut values = [0u8; 4];
        let padding = if chunk[3] == b'=' {
            if chunk[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if padding == 2 && chunk[2] != b'=' {
            return Err(EnvelopeError::corrupt("base64 填充非法"));
        }
        for (index, byte) in chunk.iter().enumerate() {
            values[index] = if index >= 4 - padding {
                0
            } else {
                match byte {
                    b'A'..=b'Z' => byte - b'A',
                    b'a'..=b'z' => byte - b'a' + 26,
                    b'0'..=b'9' => byte - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(EnvelopeError::corrupt("base64 字符非法")),
                }
            };
        }
        let packed = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        out.push((packed >> 16) as u8);
        if padding < 2 {
            out.push((packed >> 8) as u8);
        }
        if padding < 1 {
            out.push(packed as u8);
        }
    }
    Ok(out)
}

fn open_private_write(path: &Path) -> Result<fs::File, EnvelopeError> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|err| EnvelopeError::io(&format!("创建 {}", path.display()), err))
}

#[cfg(unix)]
fn set_mode_600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

/// 进程内按信封路径的互斥锁。锁序约定：`VaultRuntime::envelope_io_lock` 在外，
/// 本路径锁在内；持有本锁期间绝不获取运行时 `state` 锁。
pub fn with_path_lock<T>(path: &Path, operation: impl FnOnce() -> T) -> T {
    let lock = path_lock(path);
    let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let result = operation();
    drop(guard);
    result
}

struct ProcessLockEntry {
    file: fs::File,
    depth: Mutex<usize>,
}

/// 跨进程排他文件锁（同进程可重入）：`try_lock` 在 Windows 上走
/// `LockFileEx`，绝不经 DPAPI。
///
/// 运行时会在解锁 / 换钥 / 快照 / GC / 备份等整个生命周期持锁，而这些流程
/// 之间可能同进程嵌套调用，因此按规范化数据目录维护一个可重入计数；只有
/// 最外层 guard 释放时才真正 unlock。
pub struct VaultProcessLock {
    path: PathBuf,
    entry: Arc<ProcessLockEntry>,
}

static PROCESS_LOCK_REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<ProcessLockEntry>>>> =
    OnceLock::new();

impl VaultProcessLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, EnvelopeError> {
        fs::create_dir_all(data_dir)
            .map_err(|err| EnvelopeError::io(&format!("创建目录 {}", data_dir.display()), err))?;
        let path = data_dir.join(VAULT_LOCK_FILE);
        let key = absolute_path(&path);
        let entry = {
            let registry = PROCESS_LOCK_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
            let mut map = registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(&key) {
                Some(entry) => Arc::clone(entry),
                None => {
                    let file = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .open(&path)
                        .map_err(|err| {
                            EnvelopeError::io(&format!("打开 {}", path.display()), err)
                        })?;
                    let entry = Arc::new(ProcessLockEntry {
                        file,
                        depth: Mutex::new(0),
                    });
                    map.insert(key, Arc::clone(&entry));
                    entry
                }
            }
        };
        let mut depth = entry
            .depth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *depth == 0 {
            match entry.file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    drop(depth);
                    return Err(EnvelopeError::Busy(path.display().to_string()));
                }
                Err(TryLockError::Error(err)) => {
                    drop(depth);
                    return Err(EnvelopeError::io(
                        &format!("锁定 {}", path.display()),
                        err,
                    ));
                }
            }
        }
        *depth += 1;
        drop(depth);
        Ok(Self { path, entry })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for VaultProcessLock {
    fn drop(&mut self) {
        let mut depth = self
            .entry
            .depth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *depth > 0 {
            *depth -= 1;
        }
        if *depth == 0 {
            let _ = self.entry.file.unlock();
        }
    }
}

fn path_lock(path: &Path) -> Arc<Mutex<()>> {
    let registry = ENVELOPE_PATH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let key = absolute_path(path);
    let mut map = registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let lock = Arc::new(Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|current| current.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn unique_temp_path(target: &Path) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| ENVELOPE_FILE.to_string());
    let sequence = ENVELOPE_TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    parent.join(format!(
        "{name}.{}.{sequence}.{ENVELOPE_TMP_SUFFIX}",
        std::process::id()
    ))
}

/// 原子写入 + `sync_all` + 父目录持久项刷新（全平台严格失败即中止）。
///
/// 临时文件必须 `create_new(true)`（唯一 PID/序号名）。Windows 上使用
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` 单步原子覆盖；
/// 目录持久性通过 `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)` 打开目录句柄验证
/// 并 `CloseHandle`，任一失败都必须向上返回 `Err`，绝不静默忽略。
pub fn write_atomic_synced(path: &Path, bytes: &[u8]) -> Result<(), EnvelopeError> {
    let parent = path
        .parent()
        .ok_or_else(|| EnvelopeError::Io(format!("非法信封路径: {}", path.display())))?;
    fs::create_dir_all(parent)
        .map_err(|err| EnvelopeError::io(&format!("创建目录 {}", parent.display()), err))?;
    let tmp = unique_temp_path(path);
    let write_result = (|| {
        let mut file = open_private_write(&tmp)?;
        file.write_all(bytes)
            .map_err(|err| EnvelopeError::io("写入临时信封", err))?;
        persist_test_fault(TestPersistOp::Write)?;
        file.sync_all()
            .map_err(|err| EnvelopeError::io("刷盘临时信封", err))?;
        persist_test_fault(TestPersistOp::Sync)?;
        Ok::<(), EnvelopeError>(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = persist_test_fault(TestPersistOp::Rename) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = replace_file_atomic_synced(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(EnvelopeError::Io(format!(
            "原子替换信封文件 {} 失败: {err}",
            path.display()
        )));
    }
    #[cfg(unix)]
    set_mode_600(path);
    persist_test_fault(TestPersistOp::DirectorySync)?;
    sync_parent_directory(path)?;
    Ok(())
}

/// 共享掉电安全换文件协议：Windows 单步 `MoveFileExW` 覆盖，Unix `rename`。
///
/// 严禁先 `rename(dest -> .prev)` 再落地新文件——那会在主路径制造掉电悬空窗口。
pub fn replace_file_atomic_synced(source: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("创建目标目录 {} 失败: {err}", parent.display()))?;
        verify_directory_available(parent)?;
    }
    #[cfg(windows)]
    {
        win32_move_file_replace(source, dest)?;
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, dest).map_err(|err| {
            format!(
                "原子替换 {} -> {} 失败: {err}",
                source.display(),
                dest.display()
            )
        })?;
    }
    if let Some(parent) = dest.parent() {
        sync_directory_strict(parent)?;
    }
    Ok(())
}

fn sync_parent_directory(path: &Path) -> Result<(), EnvelopeError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|err| {
                EnvelopeError::io(&format!("刷新目录持久项 {}", parent.display()), err)
            })?;
    }
    #[cfg(windows)]
    {
        verify_directory_available(parent).map_err(|err| {
            EnvelopeError::Io(format!("刷新目录持久项 {} 失败: {err}", parent.display()))
        })?;
        sync_directory_strict(parent).map_err(|err| {
            EnvelopeError::Io(format!("刷新目录持久项 {} 失败: {err}", parent.display()))
        })?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = parent;
    }
    Ok(())
}

fn sync_directory_strict(parent: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|err| format!("目录 {} 持久同步失败: {err}", parent.display()))?;
    }
    #[cfg(windows)]
    {
        verify_directory_available(parent)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = parent;
    }
    Ok(())
}

pub(crate) fn verify_directory_available_pub(parent: &Path) -> Result<(), String> {
    verify_directory_available(parent)
}

fn verify_directory_available(parent: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win32_verify_directory(parent)
    }
    #[cfg(not(windows))]
    {
        let metadata = fs::metadata(parent)
            .map_err(|err| format!("读取目录 {} 失败: {err}", parent.display()))?;
        if !metadata.is_dir() {
            return Err(format!("路径 {} 不是目录", parent.display()));
        }
        Ok(())
    }
}

pub fn pending_envelope_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ENVELOPE_PENDING_FILE)
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const INVALID_HANDLE_VALUE: isize = -1;

    type Handle = isize;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    fn wide(path: &Path) -> Vec<u16> {
        let mut units: Vec<u16> = path.as_os_str().encode_wide().collect();
        units.push(0);
        units
    }

    pub(super) fn move_file_replace(source: &Path, dest: &Path) -> Result<(), String> {
        let source = wide(source);
        let dest = wide(dest);
        let ok = unsafe {
            MoveFileExW(
                source.as_ptr(),
                dest.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(format!(
                "MoveFileExW 原子替换失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub(super) fn verify_directory(path: &Path) -> Result<(), String> {
        let path = wide(path);
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateFileW 打开目录失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let closed = unsafe { CloseHandle(handle as *mut c_void) };
        if closed == 0 {
            return Err(format!(
                "CloseHandle 目录句柄失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn win32_move_file_replace(source: &Path, dest: &Path) -> Result<(), String> {
    win32::move_file_replace(source, dest)
}

#[cfg(windows)]
fn win32_verify_directory(path: &Path) -> Result<(), String> {
    win32::verify_directory(path)
}

/// `#[cfg(test)]` 可注入持久性失败点（生产恒为空操作）。
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) enum TestPersistOp {
    Write,
    Sync,
    Rename,
    DirectorySync,
}

#[cfg(test)]
pub(crate) const TEST_PERSIST_WRITE: u8 = 0b0001;
#[cfg(test)]
pub(crate) const TEST_PERSIST_SYNC: u8 = 0b0010;
#[cfg(test)]
pub(crate) const TEST_PERSIST_RENAME: u8 = 0b0100;
#[cfg(test)]
pub(crate) const TEST_PERSIST_DIR_SYNC: u8 = 0b1000;

#[cfg(test)]
thread_local! {
    static TEST_PERSIST_FAULT_MASK: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn set_test_persist_fault_mask(mask: u8) {
    TEST_PERSIST_FAULT_MASK.with(|value| value.set(mask));
}

#[cfg(test)]
pub(crate) fn clear_test_persist_fault_mask() {
    TEST_PERSIST_FAULT_MASK.with(|value| value.set(0));
}

fn persist_test_fault(op: TestPersistOp) -> Result<(), EnvelopeError> {
    #[cfg(test)]
    {
        let mask = TEST_PERSIST_FAULT_MASK.with(|value| value.get());
        let bit = match op {
            TestPersistOp::Write => TEST_PERSIST_WRITE,
            TestPersistOp::Sync => TEST_PERSIST_SYNC,
            TestPersistOp::Rename => TEST_PERSIST_RENAME,
            TestPersistOp::DirectorySync => TEST_PERSIST_DIR_SYNC,
        };
        if mask & bit != 0 {
            return Err(EnvelopeError::Io(format!(
                "注入持久性失败: {op:?}"
            )));
        }
    }
    #[cfg(not(test))]
    {
        let _ = op;
    }
    Ok(())
}

fn json_contains_forbidden_secret_field(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map.iter().any(|(key, inner)| {
            is_forbidden_secret_field(key) || json_contains_forbidden_secret_field(inner)
        }),
        serde_json::Value::Array(items) => {
            items.iter().any(json_contains_forbidden_secret_field)
        }
        _ => false,
    }
}

fn is_forbidden_secret_field(name: &str) -> bool {
    matches!(
        name,
        "mnemonic"
            | "mnemonic_phrase"
            | "seed"
            | "seed_phrase"
            | "entropy"
            | "passphrase"
            | "password"
            | "private_key"
            | "secret_key"
            | "recovery_words"
            | "db_key"
            | "cold_root_key"
            | "root_key"
    )
}

pub fn backup_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(ENVELOPE_BACKUP_FILE)
}

pub fn envelope_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ENVELOPE_BACKUP_FILE)
}

/// 全文件长度零覆写 -> 刷盘 -> 删除；`minimum_len` 保证短文件也覆盖期望长度。
fn zero_overwrite_remove(path: &Path, minimum_len: usize) -> Result<(), EnvelopeError> {
    if !path.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| EnvelopeError::io(&format!("读取 {}", path.display()), err))?;
    if !metadata.is_file() {
        return Err(EnvelopeError::Io(format!(
            "{} 不是普通文件，拒绝清理",
            path.display()
        )));
    }
    let len = (metadata.len() as usize).max(minimum_len);
    if len > 0 {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|err| EnvelopeError::io(&format!("打开 {}", path.display()), err))?;
        file.write_all(&vec![0u8; len])
            .map_err(|err| EnvelopeError::io(&format!("零覆盖 {}", path.display()), err))?;
        file.sync_all()
            .map_err(|err| EnvelopeError::io(&format!("刷盘 {}", path.display()), err))?;
        drop(file);
    }
    fs::remove_file(path)
        .map_err(|err| EnvelopeError::io(&format!("删除 {}", path.display()), err))?;
    if path.exists() {
        return Err(EnvelopeError::Io(format!(
            "{} 零覆盖删除后仍然存在",
            path.display()
        )));
    }
    Ok(())
}

/// 口令轮换成功后销毁旧口令 `.bak`（全文件零覆写 + 刷盘 + 删除）。
pub(crate) fn destroy_backup_locked(primary_path: &Path) -> Result<(), EnvelopeError> {
    zero_overwrite_remove(&backup_path(primary_path), 0)
}

pub(crate) fn cleanup_temp_artifacts(data_dir: &Path) {
    let Ok(entries) = fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(ENVELOPE_FILE) && name.ends_with(".tmp") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn envelope_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ENVELOPE_FILE)
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-envelope-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_params() -> Argon2Params {
        Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn build(passphrase: &[u8], params: Argon2Params, root: &MasterKey) -> VaultEnvelope {
        let kdf_salt = crypto::random_bytes::<SALT_LEN>().unwrap();
        let hkdf_salt = crypto::random_bytes::<SALT_LEN>().unwrap();
        let nonce = crypto::random_bytes::<NONCE_LEN>().unwrap();
        VaultEnvelope::build_with_components(
            passphrase,
            params,
            &kdf_salt,
            &hkdf_salt,
            &nonce,
            &[],
            root,
        )
        .unwrap()
    }

    const RECOVERY_PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";

    fn recovery_words() -> Vec<&'static str> {
        RECOVERY_PHRASE.split(' ').collect()
    }

    fn test_keys() -> VaultMasterKeys {
        VaultMasterKeys::from_parts([0x21u8; KEY_LEN], [0x42u8; KEY_LEN])
    }

    #[test]
    fn v2_dual_slots_open_same_keys_and_aad_rejects_tamper() {
        let dir = temp_dir("v2-dual");
        let hkdf_salt = [0x11u8; SALT_LEN];
        let keys = test_keys();
        let words = recovery_words();
        assert!(VaultEnvelope::forge_v2(
            b"v2 passphrase 1!",
            None,
            test_params(),
            &keys,
            &hkdf_salt,
            1,
            None
        )
        .is_err());

        let envelope = VaultEnvelope::forge_v2_with_test_params(
            b"v2 passphrase 1!",
            Some(&words),
            test_params(),
            &keys,
            &hkdf_salt,
            3,
            None,
        )
        .unwrap();
        assert_eq!(envelope.version, ENVELOPE_VERSION_V2);
        assert_eq!(envelope.argon2_params, test_params());
        assert_eq!(envelope.recovery_slot_kinds(), vec!["bip39_24".to_string()]);
        assert!(envelope.has_recovery_slot());
        assert!(envelope.vault_id.as_deref().is_some_and(is_uuid_v4));

        let expected = keys.encode_pair_bytes();
        let by_pass = envelope
            .open_master_keys_with_passphrase(b"v2 passphrase 1!")
            .unwrap();
        assert_eq!(&by_pass.encode_pair_bytes()[..], &expected[..]);
        let by_words = envelope
            .open_master_keys_with_recovery(&words)
            .unwrap();
        assert_eq!(&by_words.encode_pair_bytes()[..], &expected[..]);

        let mut tampered_id = envelope.clone();
        tampered_id.vault_id = Some("00000000-0000-4000-8000-000000000000".to_string());
        assert!(matches!(
            tampered_id.open_master_keys_with_passphrase(b"v2 passphrase 1!"),
            Err(EnvelopeError::Crypto(CryptoError::DecryptFailed))
        ));

        let mut tampered_generation = envelope.clone();
        tampered_generation.generation += 1;
        assert!(tampered_generation
            .open_master_keys_with_passphrase(b"v2 passphrase 1!")
            .is_err());

        let mut swapped = envelope.clone();
        swapped.passphrase_slot = envelope.recovery_slot.clone();
        swapped.recovery_slot = envelope.passphrase_slot.clone();
        assert!(swapped
            .open_master_keys_with_passphrase(b"v2 passphrase 1!")
            .is_err());
        assert!(swapped.open_master_keys_with_recovery(&words).is_err());

        let mut wrong_words = words.clone();
        wrong_words[23] = "abandon";
        assert!(envelope
            .open_master_keys_with_recovery(&wrong_words)
            .is_err());

        let path = dir.join(ENVELOPE_FILE);
        envelope.save_atomic(&path).unwrap();
        let loaded = VaultEnvelope::load(&path).unwrap();
        assert_eq!(loaded, envelope);
        assert_eq!(
            &loaded
                .open_master_keys_with_recovery(&words)
                .unwrap()
                .encode_pair_bytes()[..],
            &expected[..]
        );
        let json = fs::read_to_string(&path).unwrap();
        assert!(json.contains("\"version\": 2"));
        assert!(!json.contains("wrapped_root_key_b64"));

        let rewrapped = loaded
            .rewrap_v2(&keys, b"v2 passphrase 2!", None, 4)
            .unwrap();
        assert!(!rewrapped.has_recovery_slot());
        assert!(rewrapped
            .open_master_keys_with_passphrase(b"v2 passphrase 1!")
            .is_err());
        assert_eq!(
            &rewrapped
                .open_master_keys_with_passphrase(b"v2 passphrase 2!")
                .unwrap()
                .encode_pair_bytes()[..],
            &expected[..]
        );
        assert!(rewrapped.open_master_keys_with_recovery(&words).is_err());
        assert!(rewrapped.recovery_slot_kinds().is_empty());
        rewrapped.save_atomic(&path).unwrap();
        fs::write(&path, b"{ corrupt v2 primary").unwrap();
        let recovered_v2 = VaultEnvelope::load_with_recovery(&path).unwrap();
        assert_eq!(recovered_v2, loaded);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_envelope_maps_to_identical_master_subkeys() {
        let root = MasterKey::from_bytes([0x33u8; KEY_LEN]);
        let envelope = build(b"v1 compatibility 1!", test_params(), &root);
        let hkdf_salt = envelope.hkdf_salt().unwrap();
        let keys = envelope
            .open_master_keys_with_passphrase(b"v1 compatibility 1!")
            .unwrap();
        let mapped = keys.derive_subkeys(&hkdf_salt).unwrap();
        let legacy = crypto::derive_subkeys(&root, &hkdf_salt).unwrap();
        assert_eq!(&mapped.db()[..], &legacy.db()[..]);
        assert_eq!(&mapped.hot()[..], &legacy.hot()[..]);
        assert_eq!(&mapped.cold()[..], &legacy.cold()[..]);
        assert_eq!(&mapped.mail()[..], &legacy.mail()[..]);
        assert_eq!(&mapped.pwd_hmac()[..], &legacy.pwd_hmac()[..]);
        assert!(!envelope.has_recovery_slot());
        assert!(envelope
            .open_master_keys_with_recovery(&recovery_words())
            .is_err());
    }

    #[test]
    fn pending_envelope_is_ciphertext_only_and_removable() {
        let dir = temp_dir("pending");
        let keys = test_keys();
        let words = recovery_words();
        let envelope = VaultEnvelope::forge_v2_with_test_params(
            b"pending passphrase 1!",
            Some(&words),
            test_params(),
            &keys,
            &[0x55u8; SALT_LEN],
            1,
            None,
        )
        .unwrap();
        envelope.save_pending_synced(&dir).unwrap();
        let pending = pending_envelope_path(&dir);
        assert!(pending.is_file());
        let text = fs::read_to_string(&pending).unwrap();
        assert!(!text.contains("pending passphrase 1!"));
        assert!(!text.contains("legal winner"));
        assert!(!text.contains("\"passphrase\":"));
        assert!(!text.contains("\"mnemonic\":"));

        let loaded = VaultEnvelope::load_pending(&dir).unwrap().unwrap();
        assert_eq!(loaded, envelope);
        VaultEnvelope::remove_pending_synced(&dir).unwrap();
        assert!(VaultEnvelope::load_pending(&dir).unwrap().is_none());
        assert!(!pending.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_lock_is_reentrant_in_process_and_exclusive_across_processes() {
        let dir = temp_dir("process-lock");
        let first = VaultProcessLock::acquire(&dir).unwrap();
        assert!(dir.join(VAULT_LOCK_FILE).is_file());
        assert!(first.path().ends_with(VAULT_LOCK_FILE));

        // A-B4：同进程嵌套流程（解锁->快照->换钥）必须可重入，不能自死锁。
        let nested = VaultProcessLock::acquire(&dir).unwrap();
        drop(nested);

        // 真实子进程持有竞争句柄验证跨进程排他性。
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("core::storage::envelope::tests::process_lock_child_contender")
            .arg("--nocapture")
            .env("AV_LOCK_CHILD_DIR", &dir)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "第二进程应因跨进程排他锁而 Busy（exit={status:?}）"
        );

        drop(first);
        let second = VaultProcessLock::acquire(&dir).unwrap();
        drop(second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_lock_child_contender() {
        let Ok(dir) = std::env::var("AV_LOCK_CHILD_DIR") else {
            return;
        };
        let acquired = VaultProcessLock::acquire(Path::new(&dir));
        let code = if matches!(acquired, Err(EnvelopeError::Busy(_))) {
            0
        } else {
            3
        };
        std::process::exit(code);
    }

    #[test]
    fn atomic_write_keeps_backup_and_cleans_tmp() {
        let dir = temp_dir("atomic");
        let path = dir.join(ENVELOPE_FILE);
        let tmp = dir.join(ENVELOPE_TMP_FILE);
        let bak = dir.join(ENVELOPE_BACKUP_FILE);

        let first = build(b"first passphrase 1!", test_params(), &MasterKey::from_bytes([7u8; KEY_LEN]));
        first.save_atomic(&path).unwrap();
        assert!(path.is_file());
        assert!(!tmp.exists());
        let first_bytes = fs::read(&path).unwrap();
        // A-B3：无凭证时默认严格模式不覆盖旧 `.bak`，但缺失的 `.bak` 会以
        // 新主信封补齐，保证至少存在一份可恢复副本。
        assert_eq!(fs::read(&bak).unwrap(), first_bytes);

        let second = build(b"second passphrase 2!", test_params(), &MasterKey::from_bytes([8u8; KEY_LEN]));
        second
            .save_atomic_verified_locked(&path, true)
            .unwrap();
        assert!(!tmp.exists(), "原子写入后不得残留 .tmp");
        assert_eq!(fs::read(&bak).unwrap(), first_bytes);
        let loaded = VaultEnvelope::load(&path).unwrap();
        assert_eq!(loaded.wrapped_root_key_b64, second.wrapped_root_key_b64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_aad_tamper_rejected_while_counter_changes_stay_decryptable() {
        let dir = temp_dir("aad");
        let path = dir.join(ENVELOPE_FILE);
        let passphrase = b"header aad passphrase 9!";
        let root = MasterKey::from_bytes([3u8; KEY_LEN]);
        let envelope = build(passphrase, test_params(), &root);
        envelope.save_atomic(&path).unwrap();

        // 可变失败计数不进入 AAD：更新后仍可解密。
        let mut counted = envelope.clone();
        counted.record_failure(now_millis());
        counted.save_atomic(&path).unwrap();
        let reopened = VaultEnvelope::load(&path).unwrap();
        assert_eq!(
            reopened.open_root_key(passphrase).unwrap().as_bytes(),
            root.as_bytes()
        );

        // 篡改 recovery_slots（KEK 不变，只有 AAD 能拦截）。
        let mut tampered = reopened.clone();
        tampered.recovery_slots.push(RecoverySlot {
            slot_id: "slot_x".to_string(),
            kind: "recovery_phrase".to_string(),
            enabled: true,
            wrapped_root_key_b64: None,
        });
        assert!(matches!(
            tampered.open_root_key(passphrase),
            Err(EnvelopeError::Crypto(CryptoError::DecryptFailed))
        ));

        // 篡改 nonce / 版本也必须失败。
        let mut nonce_tampered = reopened.clone();
        nonce_tampered.nonce_b64 = base64_encode(&[0u8; NONCE_LEN]);
        assert!(nonce_tampered.open_root_key(passphrase).is_err());

        let mut version_tampered = reopened;
        version_tampered.version = 2;
        assert!(version_tampered.open_root_key(passphrase).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn argon2_params_persist_verbatim_across_reopen() {
        let dir = temp_dir("params");
        let path = dir.join(ENVELOPE_FILE);
        let params = Argon2Params {
            memory_kib: 9 * 1024,
            iterations: 2,
            parallelism: 3,
        };
        let root = MasterKey::from_bytes([5u8; KEY_LEN]);
        build(b"params passphrase 1!", params, &root)
            .save_atomic(&path)
            .unwrap();

        let loaded = VaultEnvelope::load(&path).unwrap();
        assert_eq!(loaded.argon2_params, params);
        assert_eq!(
            loaded.open_root_key(b"params passphrase 1!").unwrap().as_bytes(),
            root.as_bytes()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn production_params_gate_rejects_low_cost() {
        assert!(validate_production_params(&Argon2Params {
            memory_kib: 65_535,
            iterations: 3,
            parallelism: 1,
        })
        .is_err());
        assert!(validate_production_params(&Argon2Params {
            memory_kib: 65_536,
            iterations: 2,
            parallelism: 1,
        })
        .is_err());
        assert!(validate_production_params(&Argon2Params {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 5,
        })
        .is_err());
        assert!(validate_production_params(&Argon2Params {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        })
        .is_ok());
    }

    #[test]
    fn backoff_schedule_is_five_fifteen_sixty() {
        assert_eq!(backoff_secs(4), None);
        assert_eq!(backoff_secs(5), Some(5));
        assert_eq!(backoff_secs(6), Some(15));
        assert_eq!(backoff_secs(7), Some(60));
        assert_eq!(backoff_secs(99), Some(60));
    }

    #[test]
    fn base64_roundtrip_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert!(base64_decode("!!!!").is_err());
    }

    #[cfg(any(debug_assertions, test))]
    #[test]
    fn dev_migration_rewraps_legacy_material_and_destroys_it() {
        use crate::core::storage::keys::{DEV_MASTER_FILE, KDF_SALT_FILE};

        let dir = temp_dir("migrate");
        let legacy_root = [42u8; KEY_LEN];
        let legacy_salt = [24u8; SALT_LEN];
        fs::write(dir.join(DEV_MASTER_FILE), legacy_root).unwrap();
        fs::write(dir.join(KDF_SALT_FILE), legacy_salt).unwrap();

        let params = test_params();
        // forge_from_dev 强制生产参数；测试直接复用内部构造路径验证同一语义。
        let kdf_salt = crypto::random_bytes::<SALT_LEN>().unwrap();
        let nonce = crypto::random_bytes::<NONCE_LEN>().unwrap();
        let envelope = VaultEnvelope::build_with_components(
            b"migration passphrase 1!",
            params,
            &kdf_salt,
            &legacy_salt,
            &nonce,
            &[],
            &MasterKey::from_bytes(legacy_root),
        )
        .unwrap();
        assert_eq!(envelope.hkdf_salt().unwrap(), legacy_salt);
        assert_eq!(
            envelope
                .open_root_key(b"migration passphrase 1!")
                .unwrap()
                .as_bytes(),
            &legacy_root
        );

        destroy_legacy_dev_material(&dir).unwrap();
        assert!(!dir.join(DEV_MASTER_FILE).exists());
        assert!(!dir.join(KDF_SALT_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovers_from_backup_when_primary_is_corrupt_or_missing() {
        let dir = temp_dir("recovery");
        let path = dir.join(ENVELOPE_FILE);
        let first_pass = b"first recovery pass 1!";
        let second_pass = b"second recovery pass 2!";
        let first = build(
            first_pass,
            test_params(),
            &MasterKey::from_bytes([51u8; KEY_LEN]),
        );
        first.save_atomic(&path).unwrap();
        let second = build(
            second_pass,
            test_params(),
            &MasterKey::from_bytes([52u8; KEY_LEN]),
        );
        second.save_atomic(&path).unwrap();
        assert!(dir.join(ENVELOPE_BACKUP_FILE).is_file());

        fs::write(&path, b"{ corrupt envelope").unwrap();
        let recovered = VaultEnvelope::load_with_recovery(&path).unwrap();
        assert_eq!(
            recovered.open_root_key(first_pass).unwrap().as_bytes(),
            first.open_root_key(first_pass).unwrap().as_bytes()
        );
        assert!(recovered.open_root_key(second_pass).is_err());

        fs::remove_file(&path).unwrap();
        let optional = VaultEnvelope::load_optional_with_recovery(&path)
            .unwrap()
            .expect("主信封缺失时必须从同代 .bak 恢复");
        assert!(optional.open_root_key(first_pass).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_backup_shape_or_aad_is_rejected() {
        let dir = temp_dir("tampered-backup");
        let path = dir.join(ENVELOPE_FILE);
        let backup = dir.join(ENVELOPE_BACKUP_FILE);
        let passphrase = b"tampered backup pass 1!";
        let root = MasterKey::from_bytes([61u8; KEY_LEN]);
        let envelope = build(passphrase, test_params(), &root);
        envelope.save_atomic(&path).unwrap();

        let mut aad_tampered = envelope.clone();
        aad_tampered.nonce_b64 = base64_encode(&[0u8; NONCE_LEN]);
        fs::write(&backup, serde_json::to_vec(&aad_tampered).unwrap()).unwrap();
        fs::write(&path, b"broken primary").unwrap();
        let loaded = VaultEnvelope::load_with_recovery(&path).unwrap();
        assert!(matches!(
            loaded.open_root_key(passphrase),
            Err(EnvelopeError::Crypto(CryptoError::DecryptFailed))
        ));

        let mut shape_tampered = envelope.clone();
        shape_tampered.version = 99;
        fs::write(&backup, serde_json::to_vec(&shape_tampered).unwrap()).unwrap();
        assert!(VaultEnvelope::load_with_recovery(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_primary_never_overwrites_good_backup() {
        let dir = temp_dir("backup-safety");
        let path = dir.join(ENVELOPE_FILE);
        let backup = dir.join(ENVELOPE_BACKUP_FILE);
        let first = build(
            b"good backup pass 1!",
            test_params(),
            &MasterKey::from_bytes([71u8; KEY_LEN]),
        );
        first.save_atomic(&path).unwrap();
        let second = build(
            b"good primary pass 2!",
            test_params(),
            &MasterKey::from_bytes([72u8; KEY_LEN]),
        );
        second.save_atomic(&path).unwrap();
        let good_backup = fs::read(&backup).unwrap();

        fs::write(&path, b"not a valid envelope").unwrap();
        let third = build(
            b"replacement pass 3!",
            test_params(),
            &MasterKey::from_bytes([73u8; KEY_LEN]),
        );
        third.save_atomic(&path).unwrap();
        assert_eq!(
            fs::read(&backup).unwrap(),
            good_backup,
            "主信封损坏时绝不能把坏文件覆盖到好 .bak"
        );
        assert!(VaultEnvelope::load(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_atomic_saves_leave_no_temp_files_and_last_write_wins() {
        let dir = temp_dir("concurrent-save");
        let path = dir.join(ENVELOPE_FILE);
        let envelopes = (0..8u8)
            .map(|index| {
                build(
                    b"concurrent save pass 1!",
                    test_params(),
                    &MasterKey::from_bytes([index; KEY_LEN]),
                )
            })
            .collect::<Vec<_>>();
        std::thread::scope(|scope| {
            for envelope in &envelopes {
                let path = path.clone();
                scope.spawn(move || envelope.save_atomic(&path).unwrap());
            }
        });
        assert!(VaultEnvelope::load(&path).is_ok());
        let leftovers = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "并发原子写入不得残留任何 .tmp");
        let _ = fs::remove_dir_all(&dir);
    }

    fn test_v2_keys() -> VaultMasterKeys {
        VaultMasterKeys::from_parts([9u8; KEY_LEN], [8u8; KEY_LEN])
    }

    fn test_words() -> Zeroizing<Vec<String>> {
        bip39::generate_mnemonic_24().unwrap()
    }

    fn reseal_slot_legacy(
        envelope: &VaultEnvelope,
        kind: &str,
        kdf_material: &[u8],
    ) -> EnvelopeV2Slot {
        let slot = if kind == "passphrase" {
            envelope.passphrase_slot.as_ref().unwrap()
        } else {
            envelope.recovery_slot.as_ref().unwrap()
        };
        let salt = decode_fixed::<SALT_LEN>(&slot.kdf_salt_b64, "salt").unwrap();
        let nonce = decode_fixed::<NONCE_LEN>(&slot.nonce_b64, "nonce").unwrap();
        let kek = crypto::derive_master_key(
            kdf_material,
            &salt,
            slot.argon2_params.memory_kib,
            slot.argon2_params.iterations,
            slot.argon2_params.parallelism,
        )
        .unwrap();
        let aad = v2_aad_legacy(
            envelope.vault_id.as_deref().unwrap(),
            envelope.generation,
            kind,
        );
        let pair = test_v2_keys().encode_pair_bytes();
        let wrapped = crypto::seal_with_nonce(kek.as_bytes(), &aad, &nonce, &pair[..]).unwrap();
        EnvelopeV2Slot {
            kdf_salt_b64: slot.kdf_salt_b64.clone(),
            nonce_b64: slot.nonce_b64.clone(),
            argon2_params: slot.argon2_params,
            wrapped_keys_b64: base64_encode(&wrapped),
        }
    }

    #[test]
    fn v2_aad_binds_hkdf_salt_and_slot_configuration() {
        let words = test_words();
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let keys = test_v2_keys();
        let salt = [7u8; SALT_LEN];
        let envelope = VaultEnvelope::forge_v2_with_test_params(
            b"v2 bind pass 1!",
            Some(&refs),
            test_params(),
            &keys,
            &salt,
            3,
            None,
        )
        .unwrap();
        assert!(envelope
            .open_master_keys_with_passphrase(b"v2 bind pass 1!")
            .is_ok());

        let mut salt_tampered = envelope.clone();
        salt_tampered.hkdf_salt_b64 = base64_encode(&[6u8; SALT_LEN]);
        assert!(salt_tampered
            .open_master_keys_with_passphrase(b"v2 bind pass 1!")
            .is_err(), "篡改合法长度 hkdf_salt 必须 100% 解封失败");
        assert!(salt_tampered
            .open_master_keys_with_recovery(&refs)
            .is_err());

        let mut dropped_recovery = envelope.clone();
        dropped_recovery.recovery_slot = None;
        assert!(dropped_recovery
            .open_master_keys_with_passphrase(b"v2 bind pass 1!")
            .is_err(), "删除 recovery_slot 必须改变槽配置 AAD");

        let mut swapped = envelope.clone();
        swapped.passphrase_slot = envelope.recovery_slot.clone();
        swapped.recovery_slot = envelope.passphrase_slot.clone();
        assert!(swapped
            .open_master_keys_with_passphrase(b"v2 bind pass 1!")
            .is_err(), "交换双槽必须 100% 解封失败");
    }

    #[test]
    fn legacy_v2_aad_is_upgraded_and_then_rejects_hkdf_tamper() {
        let words = test_words();
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let keys = test_v2_keys();
        let salt = [5u8; SALT_LEN];
        let mut envelope = VaultEnvelope::forge_v2_with_test_params(
            b"legacy aad pass 1!",
            Some(&refs),
            test_params(),
            &keys,
            &salt,
            2,
            None,
        )
        .unwrap();
        // 伪造历史 v2 AAD 信封（未绑定 hkdf_salt / 槽配置）。
        envelope.passphrase_slot = Some(reseal_slot_legacy(
            &envelope,
            "passphrase",
            b"legacy aad pass 1!",
        ));
        let recovery_entropy = bip39::mnemonic_24_to_entropy(&refs).unwrap();
        envelope.recovery_slot = Some(reseal_slot_legacy(
            &envelope,
            "recovery",
            recovery_entropy.as_slice(),
        ));

        let opened = envelope
            .open_master_keys_with_passphrase_detailed(b"legacy aad pass 1!")
            .unwrap();
        assert!(opened.legacy_aad, "历史 AAD 必须在受控路径成功读取");
        let upgraded = envelope
            .upgrade_passphrase_slot_aad(&keys, b"legacy aad pass 1!")
            .unwrap();
        let upgraded = upgraded.upgrade_recovery_slot_aad(&keys, &refs).unwrap();
        assert!(upgraded
            .open_master_keys_with_passphrase_detailed(b"legacy aad pass 1!")
            .unwrap()
            .legacy_aad
            == false);
        assert!(upgraded
            .open_master_keys_with_recovery_detailed(&refs)
            .unwrap()
            .legacy_aad
            == false);

        let mut tampered = upgraded;
        tampered.hkdf_salt_b64 = base64_encode(&[4u8; SALT_LEN]);
        assert!(tampered
            .open_master_keys_with_passphrase(b"legacy aad pass 1!")
            .is_err(), "升级后篡改 hkdf_salt 必须被拒");
        assert!(tampered.open_master_keys_with_recovery(&refs).is_err());
    }

    #[test]
    fn persistence_failures_abort_atomic_commit_without_residue() {
        static HOOK_LOCK: Mutex<()> = Mutex::new(());
        let _guard = HOOK_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = temp_dir("persist-fault");
        let path = dir.join(ENVELOPE_FILE);
        fs::write(&path, b"original").unwrap();
        for (mask, label) in [
            (TEST_PERSIST_WRITE, "write"),
            (TEST_PERSIST_SYNC, "sync"),
            (TEST_PERSIST_RENAME, "rename"),
            (TEST_PERSIST_DIR_SYNC, "dir-sync"),
        ] {
            set_test_persist_fault_mask(mask);
            let result = write_atomic_synced(&path, b"next");
            clear_test_persist_fault_mask();
            assert!(result.is_err(), "{label} 失败必须向上返回 Err");
            if label != "dir-sync" {
                assert_eq!(fs::read(&path).unwrap(), b"original");
            }
            let leftovers = fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
                .count();
            assert_eq!(leftovers, 0, "{label} 失败后不得残留 .tmp");
        }

        set_test_persist_fault_mask(TEST_PERSIST_RENAME);
        let pending_result = VaultEnvelope::forge_v2_with_test_params(
            b"pending pass 1!",
            None,
            test_params(),
            &test_v2_keys(),
            &[3u8; SALT_LEN],
            1,
            None,
        )
        .unwrap()
        .save_pending_synced(&dir);
        clear_test_persist_fault_mask();
        assert!(pending_result.is_err());
        assert!(!pending_envelope_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
