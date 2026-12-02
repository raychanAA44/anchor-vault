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
//! * 原子写入顺序：`vault.envelope.tmp` -> `sync_all` -> 备份旧文件到
//!   `vault.envelope.bak` -> `fs::rename` 覆盖正式文件。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::Params;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::crypto::{
    self, CryptoError, MasterKey, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use crate::ipc::{Argon2Params, RecoverySlot};

pub const ENVELOPE_FILE: &str = "vault.envelope";
pub const ENVELOPE_BACKUP_FILE: &str = "vault.envelope.bak";
pub const ENVELOPE_TMP_FILE: &str = "vault.envelope.tmp";
pub const ENVELOPE_VERSION: u32 = 1;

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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelope {
    pub version: u32,
    pub argon2_params: Argon2Params,
    pub kdf_salt_b64: String,
    pub hkdf_salt_b64: String,
    pub nonce_b64: String,
    #[serde(default)]
    pub recovery_slots: Vec<RecoverySlot>,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until_ms: Option<i64>,
    pub wrapped_root_key_b64: String,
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

    pub fn load_optional(path: &Path) -> Result<Option<Self>, EnvelopeError> {
        match Self::load(path) {
            Ok(envelope) => Ok(Some(envelope)),
            Err(EnvelopeError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }

    /// 原子保存：临时文件刷盘 -> 备份旧文件 -> 原子改名覆盖。
    pub fn save_atomic(&self, path: &Path) -> Result<(), EnvelopeError> {
        self.validate_shape()?;
        let parent = path
            .parent()
            .ok_or_else(|| EnvelopeError::Io(format!("非法信封路径: {}", path.display())))?;
        fs::create_dir_all(parent)
            .map_err(|err| EnvelopeError::io(&format!("创建目录 {}", parent.display()), err))?;

        let tmp = parent.join(ENVELOPE_TMP_FILE);
        let backup = parent.join(ENVELOPE_BACKUP_FILE);
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| EnvelopeError::corrupt(format!("序列化 vault.envelope 失败: {err}")))?;
        bytes.push(b'\n');

        let write_result = (|| {
            let mut file = open_private_write(&tmp)?;
            file.write_all(&bytes)
                .map_err(|err| EnvelopeError::io("写入临时信封", err))?;
            file.sync_all()
                .map_err(|err| EnvelopeError::io("刷盘临时信封", err))?;
            Ok::<(), EnvelopeError>(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        // 旧文件存在时先落一份 .bak，并对备份本身刷盘。
        if path.is_file() {
            fs::copy(path, &backup)
                .map_err(|err| EnvelopeError::io("备份 vault.envelope", err))?;
            let backup_file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&backup)
                .map_err(|err| EnvelopeError::io("打开信封备份", err))?;
            backup_file
                .sync_all()
                .map_err(|err| EnvelopeError::io("刷盘信封备份", err))?;
            #[cfg(unix)]
            set_mode_600(&backup);
        }

        fs::rename(&tmp, path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            EnvelopeError::io("原子替换 vault.envelope", err)
        })?;
        #[cfg(unix)]
        set_mode_600(path);
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), EnvelopeError> {
        if self.version != ENVELOPE_VERSION {
            return Err(EnvelopeError::corrupt(format!(
                "不支持的 vault.envelope 版本: {}",
                self.version
            )));
        }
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

    for (name, len) in [(DEV_MASTER_FILE, KEY_LEN), (KDF_SALT_FILE, SALT_LEN)] {
        let path = data_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| EnvelopeError::io(&format!("打开 {}", path.display()), err))?;
        file.write_all(&vec![0u8; len])
            .map_err(|err| EnvelopeError::io(&format!("零覆盖 {}", path.display()), err))?;
        file.sync_all()
            .map_err(|err| EnvelopeError::io(&format!("刷盘 {}", path.display()), err))?;
        drop(file);
        fs::remove_file(&path)
            .map_err(|err| EnvelopeError::io(&format!("删除 {}", path.display()), err))?;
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
    options.create(true).truncate(true).write(true);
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
        assert!(!bak.exists(), "首次写入不应凭空生成备份");
        let first_bytes = fs::read(&path).unwrap();

        let second = build(b"second passphrase 2!", test_params(), &MasterKey::from_bytes([8u8; KEY_LEN]));
        second.save_atomic(&path).unwrap();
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
}
