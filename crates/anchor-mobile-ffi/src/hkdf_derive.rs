//! HKDF-SHA256 域派生（纯离线，对齐桌面 `src-tauri/src/core/crypto.rs`）。
//!
//! * [`derive_autofill_index_key`]：C-ABI v2 契约公式 `HKDF-SHA256(DEK, "av.v1.autofill")`（无盐）；
//! * [`derive_domain_key`] / [`derive_autofill_key_salted`]：与桌面
//!   `derive_domain_key(root, hkdf_salt, domain)`（`Hkdf::<Sha256>::new(Some(hkdf_salt), root)`）
//!   逐字节一致的带盐域派生辅助，供跨端互操作测试与后续带盐 ABI 复用。
//!
//! 所有派生输出均以 `Zeroizing` 包装，离开作用域立即清零。

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::MobileFfiError;

pub const KEY_LEN: usize = 32;
pub const HKDF_DOMAIN_AUTOFILL: &[u8] = b"av.v1.autofill";

/// 按 C-ABI v2 契约派生 32 字节 `autofill_index` 密钥：
/// `HKDF-SHA256(ikm = DEK, salt = none, info = "av.v1.autofill", len = 32)`。
pub fn derive_autofill_index_key(dek: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(None, dek)
        .expand(HKDF_DOMAIN_AUTOFILL, &mut out[..])
        .expect("32B 小于 HKDF-SHA256 最大输出长度");
    out
}

/// 与桌面 `core/crypto.rs::derive_domain_key` 完全一致的带盐 HKDF-SHA256 域派生。
pub fn derive_domain_key(
    ikm: &[u8; KEY_LEN],
    hkdf_salt: &[u8],
    domain: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, MobileFfiError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(hkdf_salt), ikm)
        .expand(domain, &mut out[..])
        .map_err(|_| MobileFfiError::FormatError("HKDF-SHA256 域派生失败".to_string()))?;
    Ok(out)
}

/// 桌面 `VaultMasterKeys::derive_autofill_key(&hkdf_salt)` 的逐字节等价实现。
pub fn derive_autofill_key_salted(
    ikm: &[u8; KEY_LEN],
    hkdf_salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, MobileFfiError> {
    derive_domain_key(ikm, hkdf_salt, HKDF_DOMAIN_AUTOFILL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        const BLOCK: usize = 64;
        let mut key_block = [0u8; BLOCK];
        if key.len() > BLOCK {
            let digest = Sha256::digest(key);
            key_block[..32].copy_from_slice(&digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; BLOCK];
        let mut opad = [0x5cu8; BLOCK];
        for idx in 0..BLOCK {
            ipad[idx] ^= key_block[idx];
            opad[idx] ^= key_block[idx];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(msg);
        let inner_digest = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        outer.finalize().into()
    }

    fn manual_hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], len: usize) -> Vec<u8> {
        let zero_salt = [0u8; 32];
        let salt_bytes: &[u8] = match salt {
            Some(value) if !value.is_empty() => value,
            _ => &zero_salt,
        };
        let prk = hmac_sha256(salt_bytes, ikm);
        let mut okm = Vec::with_capacity(len + 32);
        let mut block: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while okm.len() < len {
            let mut input = Vec::with_capacity(block.len() + info.len() + 1);
            input.extend_from_slice(&block);
            input.extend_from_slice(info);
            input.push(counter);
            block = hmac_sha256(&prk, &input).to_vec();
            okm.extend_from_slice(&block);
            counter = counter.wrapping_add(1);
        }
        okm.truncate(len);
        okm
    }

    #[test]
    fn autofill_derivation_matches_manual_rfc5869_and_empty_salt_parity() {
        let dek = [0x22u8; KEY_LEN];
        let derived = derive_autofill_index_key(&dek);
        let expected = manual_hkdf_sha256(&dek, None, HKDF_DOMAIN_AUTOFILL, KEY_LEN);
        assert_eq!(&derived[..], &expected[..]);

        // 桌面 `derive_domain_key(..., &[], ...)` 与无盐 C-ABI 公式逐字节一致。
        let desktop_empty_salt = derive_autofill_key_salted(&dek, &[]).unwrap();
        assert_eq!(&derived[..], &desktop_empty_salt[..]);
    }

    #[test]
    fn desktop_salted_autofill_derivation_matches_manual_rfc5869() {
        // 对齐桌面 `crypto.rs::autofill_domain_is_isolated_and_deterministic` 输入形态：
        // cold_root_key = [0x22; 32]，hkdf_salt = [0x33; 16]。
        let ikm = [0x22u8; KEY_LEN];
        let salt = [0x33u8; 16];
        let derived = derive_autofill_key_salted(&ikm, &salt).unwrap();
        let expected = manual_hkdf_sha256(&ikm, Some(&salt), HKDF_DOMAIN_AUTOFILL, KEY_LEN);
        assert_eq!(&derived[..], &expected[..]);

        let other_salt = [0x34u8; 16];
        let other = derive_autofill_key_salted(&ikm, &other_salt).unwrap();
        assert_ne!(&derived[..], &other[..]);
        assert_ne!(&derived[..], &derive_autofill_index_key(&ikm)[..]);
    }
}
