//! 内存安全 C-ABI 接缝（Android 16 JNI / iOS Swift Credential Provider 共享导出）。
//!
//! 安全守卫：
//! * 全部导出函数由 `std::panic::catch_unwind` 包裹，严禁 Rust panic 穿透 FFI 边界；
//! * 严格校验输入非空指针、长度上限与 `key_len == 32`；
//! * 释放缓冲区前对 `[ptr..ptr+len]` 执行 `zeroize` 清零再回收堆内存；
//! * 所有敏感中间缓冲区使用 `Zeroizing`，离开作用域立即清零。

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use zeroize::{Zeroize, Zeroizing};

use crate::autofill::{decode_autofill_index, match_domain, MAX_AUTOFILL_INDEX_BYTES};
use crate::delta_verify::{verify_delta_envelope_json, MAX_DELTA_ENVELOPE_BYTES};
use crate::sd_jwt::MAX_SD_JWT_BYTES;
use crate::shamir::{MAX_SECRET_LEN, MAX_SHAMIR_JSON_BYTES, MAX_VAULT_PREFIX_LEN};
use crate::MobileFfiError;

pub const AV_FFI_OK: i32 = 0;
pub const AV_FFI_ERR_INVALID_ARGUMENT: i32 = 1;
pub const AV_FFI_ERR_SIZE_LIMIT: i32 = 2;
pub const AV_FFI_ERR_AUTH_OR_DECRYPT: i32 = 3;
pub const AV_FFI_ERR_FORMAT: i32 = 4;
pub const AV_FFI_ERR_INTERNAL_PANIC: i32 = 5;

fn map_error_code(err: &MobileFfiError) -> i32 {
    match err {
        MobileFfiError::InvalidArgument(_) => AV_FFI_ERR_INVALID_ARGUMENT,
        MobileFfiError::SizeLimitExceeded(_) => AV_FFI_ERR_SIZE_LIMIT,
        MobileFfiError::AuthOrDecryptFailed(_) => AV_FFI_ERR_AUTH_OR_DECRYPT,
        MobileFfiError::FormatError(_) => AV_FFI_ERR_FORMAT,
    }
}

unsafe fn slice_from_raw<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a [u8], MobileFfiError> {
    if ptr.is_null() || len == 0 {
        return Err(MobileFfiError::InvalidArgument(
            "FFI 输入指针为空或长度为 0".to_string(),
        ));
    }
    if len > max_len {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "FFI 输入长度超出上限: {len} > {max_len}"
        )));
    }
    Ok(slice::from_raw_parts(ptr, len))
}

unsafe fn utf8_from_raw<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a str, MobileFfiError> {
    let bytes = slice_from_raw(ptr, len, max_len)?;
    std::str::from_utf8(bytes)
        .map_err(|_| MobileFfiError::InvalidArgument("FFI 字符串参数非合法 UTF-8".to_string()))
}

/// 将 `Vec<u8>` 转为由 `av_mobile_free_buffer` 负责零化释放的裸堆缓冲区。
unsafe fn write_out_buffer(bytes: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) {
    let mut boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    *out_ptr = raw;
    *out_len = len;
}

#[no_mangle]
pub extern "C" fn av_mobile_ffi_version() -> u32 {
    2
}

/// 零 Argon2id 解密 `autofill_index.enc` 并按域名查询匹配凭据，返回 UTF-8 JSON 数组。
///
/// # Safety
/// 调用方必须保证输入指针在对应长度范围内可读，且 `out_json_ptr` / `out_json_len` 为有效可写指针；
/// 返回 `AV_FFI_OK` 后，调用方必须使用 `av_mobile_free_buffer(*out_json_ptr, *out_json_len)` 释放缓冲区。
#[no_mangle]
pub unsafe extern "C" fn av_autofill_query_domain_json(
    blob_ptr: *const u8,
    blob_len: usize,
    vault_id_ptr: *const u8,
    vault_id_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    query_domain_ptr: *const u8,
    query_domain_len: usize,
    out_json_ptr: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    if out_json_ptr.is_null() || out_json_len.is_null() {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    *out_json_ptr = std::ptr::null_mut();
    *out_json_len = 0;

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, MobileFfiError> {
        if key_len != 32 {
            return Err(MobileFfiError::InvalidArgument(
                "autofill_key 长度必须为 32 字节".to_string(),
            ));
        }
        let blob = slice_from_raw(blob_ptr, blob_len, MAX_AUTOFILL_INDEX_BYTES)?;
        let vault_id = utf8_from_raw(vault_id_ptr, vault_id_len, 4096)?;
        let key_slice = slice_from_raw(key_ptr, key_len, 32)?;
        let key: [u8; 32] = key_slice
            .try_into()
            .map_err(|_| MobileFfiError::InvalidArgument("autofill_key 长度必须为 32 字节".to_string()))?;
        let query_domain = utf8_from_raw(query_domain_ptr, query_domain_len, 512)?;

        let payload = decode_autofill_index(blob, vault_id, &key)?;
        let hits = match_domain(&payload, query_domain);
        serde_json::to_vec(&hits)
            .map_err(|e| MobileFfiError::FormatError(format!("序列化匹配结果失败: {e}")))
    }));

    match result {
        Ok(Ok(bytes)) => {
            write_out_buffer(bytes, out_json_ptr, out_json_len);
            AV_FFI_OK
        }
        Ok(Err(err)) => map_error_code(&err),
        Err(_) => AV_FFI_ERR_INTERNAL_PANIC,
    }
}

/// 从 32 字节 DEK 派生 32 字节 `autofill_index` 密钥：
/// `HKDF-SHA256(ikm = DEK, salt = none, info = "av.v1.autofill", len = 32)`（零 Argon2id）。
///
/// # Safety
/// `dek_ptr` 必须指向 32 字节可读内存；`out_key_ptr` 必须指向 32 字节可写内存。
/// 失败时 `out_key_ptr` 的 32 字节会被清零。
#[no_mangle]
pub unsafe extern "C" fn av_autofill_derive_index_key(
    dek_ptr: *const u8,
    dek_len: usize,
    out_key_ptr: *mut u8,
    out_key_len: usize,
) -> i32 {
    if dek_len != 32 || out_key_ptr.is_null() || out_key_len != 32 {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    let result = catch_unwind(AssertUnwindSafe(
        || -> Result<Zeroizing<[u8; 32]>, MobileFfiError> {
            let dek_bytes = slice_from_raw(dek_ptr, dek_len, 32)?;
            let dek: [u8; 32] = dek_bytes.try_into().map_err(|_| {
                MobileFfiError::InvalidArgument("DEK 长度必须为 32 字节".to_string())
            })?;
            Ok(crate::hkdf_derive::derive_autofill_index_key(&dek))
        },
    ));
    let out = slice::from_raw_parts_mut(out_key_ptr, 32);
    match result {
        Ok(Ok(key)) => {
            out.copy_from_slice(&key[..]);
            AV_FFI_OK
        }
        Ok(Err(err)) => {
            out.zeroize();
            map_error_code(&err)
        }
        Err(_) => {
            out.zeroize();
            AV_FFI_ERR_INTERNAL_PANIC
        }
    }
}

/// 从 32 字节 DEK + 桌面生产 `hkdf_salt`（`vault.meta.json.salt_hex` 的 16B 原始字节）
/// 派生 32 字节 `autofill_index` 密钥：
/// `HKDF-SHA256(ikm = DEK, salt = hkdf_salt, info = "av.v1.autofill", len = 32)`，
/// 与桌面 `VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)` 逐字节一致。
///
/// `salt_len == 0` 时允许 `salt_ptr` 为 `NULL` 或任意非空值，退化为无盐派生
/// （与 `av_autofill_derive_index_key` 逐字节等价）；`salt_len > 0` 时要求
/// `salt_ptr != NULL` 且 `salt_len <= 128`。
///
/// # Safety
/// `ikm_ptr` 必须指向 32 字节可读内存；`out_key_ptr` 必须指向 32 字节可写内存；
/// `salt_len > 0` 时 `salt_ptr` 必须指向 `salt_len` 字节可读内存。
/// 失败或 panic 时 `out_key_ptr` 的 32 字节会被清零。
#[no_mangle]
pub unsafe extern "C" fn av_autofill_derive_index_key_salted(
    ikm_ptr: *const u8,
    ikm_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    out_key_ptr: *mut u8,
    out_key_len: usize,
) -> i32 {
    if out_key_ptr.is_null() || out_key_len != 32 {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    let result = catch_unwind(AssertUnwindSafe(
        || -> Result<Zeroizing<[u8; 32]>, MobileFfiError> {
            if ikm_len != 32 {
                return Err(MobileFfiError::InvalidArgument(
                    "DEK 长度必须为 32 字节".to_string(),
                ));
            }
            let ikm_bytes = slice_from_raw(ikm_ptr, ikm_len, 32)?;
            let ikm: [u8; 32] = ikm_bytes.try_into().map_err(|_| {
                MobileFfiError::InvalidArgument("DEK 长度必须为 32 字节".to_string())
            })?;
            let salt: &[u8] = if salt_len == 0 {
                &[]
            } else {
                slice_from_raw(salt_ptr, salt_len, 128)?
            };
            crate::hkdf_derive::derive_autofill_key_salted(&ikm, salt)
        },
    ));
    let out = slice::from_raw_parts_mut(out_key_ptr, 32);
    match result {
        Ok(Ok(key)) => {
            out.copy_from_slice(&key[..]);
            AV_FFI_OK
        }
        Ok(Err(err)) => {
            out.zeroize();
            map_error_code(&err)
        }
        Err(_) => {
            out.zeroize();
            AV_FFI_ERR_INTERNAL_PANIC
        }
    }
}

/// 将秘密按 M-of-N 切分为 Shamir 纸卡分片，返回 UTF-8 JSON（与桌面 `ShamirShareDto` 对齐）。
///
/// # Safety
/// 调用方必须保证输入指针在对应长度范围内可读，`out_json_ptr` / `out_json_len` 为有效可写指针；
/// 返回 `AV_FFI_OK` 后必须使用 `av_mobile_free_buffer(*out_json_ptr, *out_json_len)` 释放缓冲区。
#[no_mangle]
pub unsafe extern "C" fn av_shamir_split_json(
    secret_ptr: *const u8,
    secret_len: usize,
    threshold_m: u8,
    total_shares_n: u8,
    vault_id_prefix_ptr: *const u8,
    vault_id_prefix_len: usize,
    out_json_ptr: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    if out_json_ptr.is_null() || out_json_len.is_null() {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    *out_json_ptr = std::ptr::null_mut();
    *out_json_len = 0;

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, MobileFfiError> {
        let secret = slice_from_raw(secret_ptr, secret_len, MAX_SECRET_LEN)?;
        let prefix = utf8_from_raw(
            vault_id_prefix_ptr,
            vault_id_prefix_len,
            usize::from(MAX_VAULT_PREFIX_LEN),
        )?;
        crate::shamir::split_secret_json(secret, threshold_m, total_shares_n, prefix)
    }));

    match result {
        Ok(Ok(bytes)) => {
            write_out_buffer(bytes, out_json_ptr, out_json_len);
            AV_FFI_OK
        }
        Ok(Err(err)) => map_error_code(&err),
        Err(_) => AV_FFI_ERR_INTERNAL_PANIC,
    }
}

/// 从 Shamir 分片 JSON（对象/纸卡字符串/base64/桌面 `shares_b64` 形态）重组原始秘密字节。
///
/// # Safety
/// `out_secret_ptr` / `out_secret_len` 必须为有效可写指针；返回 `AV_FFI_OK` 后
/// 调用方必须使用 `av_mobile_free_buffer(*out_secret_ptr, *out_secret_len)` 原地零化释放。
#[no_mangle]
pub unsafe extern "C" fn av_shamir_recover_json(
    shares_json_ptr: *const u8,
    shares_json_len: usize,
    out_secret_ptr: *mut *mut u8,
    out_secret_len: *mut usize,
) -> i32 {
    if out_secret_ptr.is_null() || out_secret_len.is_null() {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    *out_secret_ptr = std::ptr::null_mut();
    *out_secret_len = 0;

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, MobileFfiError> {
        let json_bytes = slice_from_raw(shares_json_ptr, shares_json_len, MAX_SHAMIR_JSON_BYTES)?;
        let secret = crate::shamir::recover_secret_json(json_bytes)?;
        Ok(secret.to_vec())
    }));

    match result {
        Ok(Ok(bytes)) => {
            write_out_buffer(bytes, out_secret_ptr, out_secret_len);
            AV_FFI_OK
        }
        Ok(Err(err)) => map_error_code(&err),
        Err(_) => AV_FFI_ERR_INTERNAL_PANIC,
    }
}

/// 只读解码 SD-JWT 披露并核验 `_sd` SHA-256 哈希匹配，返回 UTF-8 JSON
/// （`signature_checked` 恒为 `false`，零网络请求）。
///
/// # Safety
/// `out_json_ptr` / `out_json_len` 必须为有效可写指针；返回 `AV_FFI_OK` 后
/// 调用方必须使用 `av_mobile_free_buffer(*out_json_ptr, *out_json_len)` 释放缓冲区。
#[no_mangle]
pub unsafe extern "C" fn av_privacy_decode_sd_jwt_json(
    sd_jwt_ptr: *const u8,
    sd_jwt_len: usize,
    out_json_ptr: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    if out_json_ptr.is_null() || out_json_len.is_null() {
        return AV_FFI_ERR_INVALID_ARGUMENT;
    }
    *out_json_ptr = std::ptr::null_mut();
    *out_json_len = 0;

    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, MobileFfiError> {
        let token = utf8_from_raw(sd_jwt_ptr, sd_jwt_len, MAX_SD_JWT_BYTES)?;
        crate::sd_jwt::decode_sd_jwt_json(token)
    }));

    match result {
        Ok(Ok(bytes)) => {
            write_out_buffer(bytes, out_json_ptr, out_json_len);
            AV_FFI_OK
        }
        Ok(Err(err)) => map_error_code(&err),
        Err(_) => AV_FFI_ERR_INTERNAL_PANIC,
    }
}

/// 校验 `.avdelta` 信封完整性、身份、序号、`delta_hash` 与 Ed25519 签名（不解密载荷）。
///
/// # Safety
/// 调用方必须保证各输入指针在对应长度范围内有效可读。
#[no_mangle]
pub unsafe extern "C" fn av_delta_verify_envelope(
    envelope_ptr: *const u8,
    envelope_len: usize,
    vault_id_ptr: *const u8,
    vault_id_len: usize,
    device_id_ptr: *const u8,
    device_id_len: usize,
    expected_seq: u64,
    pubkey_b64_ptr: *const u8,
    pubkey_b64_len: usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(), MobileFfiError> {
        let envelope = slice_from_raw(envelope_ptr, envelope_len, MAX_DELTA_ENVELOPE_BYTES)?;
        let vault_id = utf8_from_raw(vault_id_ptr, vault_id_len, 4096)?;
        let device_id = utf8_from_raw(device_id_ptr, device_id_len, 512)?;
        let pubkey_b64 = utf8_from_raw(pubkey_b64_ptr, pubkey_b64_len, 256)?;
        verify_delta_envelope_json(envelope, vault_id, device_id, expected_seq, pubkey_b64)?;
        Ok(())
    }));

    match result {
        Ok(Ok(())) => AV_FFI_OK,
        Ok(Err(err)) => map_error_code(&err),
        Err(_) => AV_FFI_ERR_INTERNAL_PANIC,
    }
}

/// 释放由本 crate 分配并交由调用方持有的堆缓冲区；释放前先执行 `zeroize` 清零。
///
/// # Safety
/// `ptr` 与 `len` 必须来自本 crate 的 `out_*` 输出，且不得重复释放；
/// `ptr == null` 或 `len == 0` 时安全无操作。
#[no_mangle]
pub unsafe extern "C" fn av_mobile_free_buffer(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 {
            return;
        }
        let slice_mut = slice::from_raw_parts_mut(ptr, len);
        slice_mut.zeroize();
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
    }));
}
