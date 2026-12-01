//! 金库密钥装载（Phase 1 开发态）与正式 Argon2id 解锁入口。
//!
//! Phase 1 尚未接入主密码 UI，因此开发态使用**每安装随机 32 字节密钥文件**
//! `vault.master` + 随机 `vault.kdf-salt` 派生四域子密钥。该文件只含随机密钥，
//! 不含任何业务数据；它 **不是** 最终形态，Phase 3 必须切换为 CH-14 的
//! Argon2id 主密码 / 24 词恢复短语解锁，并在锁屏与退出时清零。
//!
//! 生产红线：`vault.master` 仅允许存在于用户应用数据目录，禁止打包进仓库或日志。

use std::fs;
use std::io::Write;
use std::path::Path;

use crate::core::crypto::{self, CryptoError, MasterKey, SubKeys, KEY_LEN, SALT_LEN};
use zeroize::Zeroize;

pub const DEV_MASTER_FILE: &str = "vault.master";
pub const KDF_SALT_FILE: &str = "vault.kdf-salt";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("密钥文件读写失败: {0}")]
    Io(String),
    #[error("密钥文件长度非法: {0}")]
    InvalidLength(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

pub struct VaultKeys {
    subkeys: SubKeys,
    dev_mode: bool,
}

impl std::fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeys")
            .field("subkeys", &"<redacted>")
            .field("dev_mode", &self.dev_mode)
            .finish()
    }
}

impl VaultKeys {
    /// Phase 1 开发态：读取或生成每安装随机主密钥，派生四域子密钥。
    pub fn load_or_create_dev(data_dir: &Path) -> Result<Self, KeyError> {
        fs::create_dir_all(data_dir)
            .map_err(|err| KeyError::Io(format!("创建应用数据目录失败: {err}")))?;

        let salt = load_or_create_random::<SALT_LEN>(&data_dir.join(KDF_SALT_FILE))?;
        let mut master_bytes = load_or_create_random::<KEY_LEN>(&data_dir.join(DEV_MASTER_FILE))?;
        let master = MasterKey::from_bytes(master_bytes);
        master_bytes.zeroize();

        let subkeys = crypto::derive_subkeys(&master, &salt)?;
        Ok(Self {
            subkeys,
            dev_mode: true,
        })
    }

    /// 正式解锁入口（Phase 3 接入主密码 UI 后启用）。盐必须已存在。
    #[allow(dead_code)]
    pub fn unlock_with_passphrase(data_dir: &Path, passphrase: &[u8]) -> Result<Self, KeyError> {
        Self::unlock_with_params(
            data_dir,
            passphrase,
            crypto::DEFAULT_ARGON2_MEMORY_KIB,
            crypto::DEFAULT_ARGON2_ITERATIONS,
            crypto::DEFAULT_ARGON2_PARALLELISM,
        )
    }

    #[allow(dead_code)]
    pub fn unlock_with_params(
        data_dir: &Path,
        passphrase: &[u8],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, KeyError> {
        let salt_path = data_dir.join(KDF_SALT_FILE);
        let salt = read_exact::<SALT_LEN>(&salt_path)?;
        let master =
            crypto::derive_master_key(passphrase, &salt, memory_kib, iterations, parallelism)?;
        let subkeys = crypto::derive_subkeys(&master, &salt)?;
        Ok(Self {
            subkeys,
            dev_mode: false,
        })
    }

    pub fn subkeys(&self) -> &SubKeys {
        &self.subkeys
    }

    pub fn dev_mode(&self) -> bool {
        self.dev_mode
    }
}

fn load_or_create_random<const N: usize>(path: &Path) -> Result<[u8; N], KeyError> {
    match fs::read(path) {
        Ok(mut bytes) => {
            if bytes.len() != N {
                return Err(KeyError::InvalidLength(format!(
                    "{} 期望 {N} 字节，实际 {} 字节",
                    path.display(),
                    bytes.len()
                )));
            }
            let mut out = [0u8; N];
            out.copy_from_slice(&bytes);
            bytes.zeroize();
            Ok(out)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = crypto::random_bytes::<N>()?;
            write_atomic(path, &bytes)?;
            let out = bytes;
            bytes.zeroize();
            Ok(out)
        }
        Err(err) => Err(KeyError::Io(format!(
            "读取密钥文件 {} 失败: {err}",
            path.display()
        ))),
    }
}

#[allow(dead_code)]
fn read_exact<const N: usize>(path: &Path) -> Result<[u8; N], KeyError> {
    let mut bytes = fs::read(path)
        .map_err(|err| KeyError::Io(format!("读取密钥文件 {} 失败: {err}", path.display())))?;
    if bytes.len() != N {
        return Err(KeyError::InvalidLength(format!(
            "{} 期望 {N} 字节，实际 {} 字节",
            path.display(),
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), KeyError> {
    let tmp = path.with_extension("tmp");
    let result = (|| {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| KeyError::Io(format!("创建临时密钥文件失败: {err}")))?;
        file.write_all(bytes)
            .map_err(|err| KeyError::Io(format!("写入临时密钥文件失败: {err}")))?;
        file.sync_all()
            .map_err(|err| KeyError::Io(format!("刷盘临时密钥文件失败: {err}")))?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        KeyError::Io(format!("原子替换密钥文件失败: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-keys-{tag}-{}-{}",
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
    fn dev_keys_are_stable_and_domain_separated() {
        let dir = temp_dir("stable");
        let first = VaultKeys::load_or_create_dev(&dir).unwrap();
        let second = VaultKeys::load_or_create_dev(&dir).unwrap();
        assert_eq!(first.subkeys().db(), second.subkeys().db());
        assert_eq!(first.subkeys().hot(), second.subkeys().hot());
        assert_ne!(first.subkeys().db(), first.subkeys().hot());
        assert!(first.dev_mode());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_unlock_rejects_wrong_password() {
        let dir = temp_dir("passphrase");
        let salt = crypto::random_bytes::<SALT_LEN>().unwrap();
        write_atomic(&dir.join(KDF_SALT_FILE), &salt).unwrap();

        // 测试用低内存参数
        let right = VaultKeys::unlock_with_params(&dir, b"right", 8 * 1024, 1, 1).unwrap();
        let wrong = VaultKeys::unlock_with_params(&dir, b"wrong", 8 * 1024, 1, 1).unwrap();
        assert_ne!(right.subkeys().db(), wrong.subkeys().db());
        assert!(!right.dev_mode());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_corrupt_key_length() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join(DEV_MASTER_FILE), [1u8; 3]).unwrap();
        assert!(VaultKeys::load_or_create_dev(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
