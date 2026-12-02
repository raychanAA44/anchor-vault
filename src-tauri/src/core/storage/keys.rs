//! 金库密钥装载。
//!
//! P1B 起正式解锁路径统一走 `vault.envelope`：
//! `Argon2id(passphrase) -> KEK -> AEAD 解包 RootKey -> HKDF 派生四域子密钥`。
//!
//! 开发态 `vault.master` + `vault.kdf-salt` 只保留迁移用途，且**仅**
//! `debug_assertions` / `test` 编译；Release 二进制不存在任何自动创建或
//! 自动加载开发密钥的代码路径。

#[cfg(any(debug_assertions, test))]
use std::fs;
#[cfg(any(debug_assertions, test))]
use std::io::Write;
#[cfg(any(debug_assertions, test))]
use std::path::Path;

#[cfg(any(debug_assertions, test))]
use zeroize::Zeroize;

use crate::core::crypto::{self, CryptoError, MasterKey, SubKeys, SALT_LEN};
#[cfg(any(debug_assertions, test))]
use crate::core::crypto::KEY_LEN;

#[cfg(any(debug_assertions, test))]
pub const DEV_MASTER_FILE: &str = "vault.master";
#[cfg(any(debug_assertions, test))]
pub const KDF_SALT_FILE: &str = "vault.kdf-salt";

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)] // 开发态错误变体仅在 debug/test 迁移路径构造。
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
    /// 从信封解包出的 RootKey + `hkdf_salt` 派生四域子密钥。
    ///
    /// `root_key` 仅用于本次 HKDF，`MasterKey` 离开作用域即清零。
    pub fn from_root_key(
        root_key: &MasterKey,
        hkdf_salt: &[u8; SALT_LEN],
    ) -> Result<Self, KeyError> {
        let subkeys = crypto::derive_subkeys(root_key, hkdf_salt)?;
        Ok(Self {
            subkeys,
            dev_mode: false,
        })
    }

    pub fn subkeys(&self) -> &SubKeys {
        &self.subkeys
    }

    #[cfg(any(debug_assertions, test))]
    pub fn dev_mode(&self) -> bool {
        self.dev_mode
    }

    /// Phase 1 开发态：读取或生成每安装随机主密钥，派生四域子密钥。
    ///
    /// 仅 debug/test 编译；Release 不包含任何 `vault.master` 自动装载逻辑。
    #[cfg(any(debug_assertions, test))]
    #[allow(dead_code)]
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
}

#[cfg(any(debug_assertions, test))]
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
            let bytes = crypto::random_bytes::<N>()?;
            write_atomic(path, &bytes)?;
            Ok(bytes)
        }
        Err(err) => Err(KeyError::Io(format!(
            "读取密钥文件 {} 失败: {err}",
            path.display()
        ))),
    }
}

#[cfg(any(debug_assertions, test))]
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
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_or_create_dev_is_stable_across_instances() {
        let dir = temp_dir("stable");
        let first = VaultKeys::load_or_create_dev(&dir).unwrap();
        let second = VaultKeys::load_or_create_dev(&dir).unwrap();
        assert_eq!(first.subkeys().db(), second.subkeys().db());
        assert_eq!(first.subkeys().cold(), second.subkeys().cold());
        assert!(first.dev_mode());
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
