//! 内存安全 C-ABI 接缝（Android 16 JNI / iOS Swift Credential Provider 共享导出）。
//!
//! 安全守卫：
//! * 全部导出函数由 `std::panic::catch_unwind` 包裹，严禁 Rust panic 穿透 FFI 边界；
//! * 严格校验输入非空指针、长度上限与 `key_len == 32`；
//! * 释放缓冲区前对 `[ptr..ptr+len]` 执行 `zeroize` 清零再回收堆内存。

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use zeroize::{Zeroize, Zeroizing};

use crate::autofill::{decode_autofill_index, match_domain, MAX_AUTOFILL_INDEX_BYTES};
use crate::delta_verify::{verify_delta_envelope_json, MAX_DELTA_ENVELOPE_BYTES};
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

#[no_mangle]
pub extern "C" fn av_mobile_ffi_version() -> u32 {
    1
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
        let query_domain = utf8_from_raw(query_domain_ptr, query_domain_len, 2048)?;

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(key_slice);

        let payload = decode_autofill_index(blob, vault_id, &key)?;
        let matched = match_domain(&payload, query_domain);
        let json_bytes = serde_json::to_vec(&matched)
            .map_err(|e| MobileFfiError::FormatError(format!("序列化匹配结果失败: {e}")))?;
        Ok(json_bytes)
    }));

    match result {
        Ok(Ok(bytes)) => {
            let mut boxed = bytes.into_boxed_slice();
            let len = boxed.len();
            let raw = boxed.as_mut_ptr();
            std::mem::forget(boxed);
            *out_json_ptr = raw;
            *out_json_len = len;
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
/// `ptr` 与 `len` 必须来自本 crate 的 `out_json_ptr` / `out_json_len`，且不得重复释放；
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofill::{encode_autofill_index, AutofillEntry, AutofillIndexPayload};
    use crate::delta_verify::{
        aad_string, compute_delta_hash, signature_message, DeltaEnvelopeView, DELTA_FORMAT_VERSION,
    };
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use ed25519_dalek::{Signer, SigningKey};

    fn b64_enc(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    #[test]
    fn ffi_version_and_null_or_bad_key_guards() {
        assert_eq!(av_mobile_ffi_version(), 1);
        unsafe {
            av_mobile_free_buffer(std::ptr::null_mut(), 0);
            let mut out_ptr: *mut u8 = std::ptr::null_mut();
            let mut out_len: usize = 0;

            let code_null = av_autofill_query_domain_json(
                std::ptr::null(),
                0,
                b"v".as_ptr(),
                1,
                [0u8; 32].as_ptr(),
                32,
                b"github.com".as_ptr(),
                10,
                &mut out_ptr,
                &mut out_len,
            );
            assert_eq!(code_null, AV_FFI_ERR_INVALID_ARGUMENT);

            let code_bad_key = av_autofill_query_domain_json(
                b"AVAF".as_ptr(),
                4,
                b"v".as_ptr(),
                1,
                [0u8; 16].as_ptr(),
                16,
                b"github.com".as_ptr(),
                10,
                &mut out_ptr,
                &mut out_len,
            );
            assert_eq!(code_bad_key, AV_FFI_ERR_INVALID_ARGUMENT);
        }
    }

    #[test]
    fn ffi_autofill_query_domain_roundtrip_and_zeroize_free() {
        let key = [0x88u8; 32];
        let payload = AutofillIndexPayload {
            vault_id: "vault-ffi-1".to_string(),
            generation: 2,
            exported_at_ms: 1_700_000_000_000,
            entries: vec![AutofillEntry {
                entity_id: "ent-1".to_string(),
                domain: "github.com".to_string(),
                title: "GitHub".to_string(),
                username: Some("dev".to_string()),
                password: "ffi-secret-password".to_string(),
                totp_secret: None,
                updated_at: 1_700_000_000_000,
            }],
        };
        let blob = encode_autofill_index(&payload, &key).expect("encode");

        unsafe {
            let mut out_ptr: *mut u8 = std::ptr::null_mut();
            let mut out_len: usize = 0;
            let domain = b"app.github.com";
            let rc = av_autofill_query_domain_json(
                blob.as_ptr(),
                blob.len(),
                payload.vault_id.as_ptr(),
                payload.vault_id.len(),
                key.as_ptr(),
                key.len(),
                domain.as_ptr(),
                domain.len(),
                &mut out_ptr,
                &mut out_len,
            );
            assert_eq!(rc, AV_FFI_OK);
            assert!(!out_ptr.is_null());
            assert!(out_len > 2);

            let out_slice = slice::from_raw_parts(out_ptr, out_len);
            let parsed: Vec<AutofillEntry> = serde_json::from_slice(out_slice).expect("json");
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].password, "ffi-secret-password");

            av_mobile_free_buffer(out_ptr, out_len);
        }
    }

    #[test]
    fn ffi_delta_verify_envelope_positive_and_negative() {
        let sync_key = [0x19u8; 32];
        let signing = SigningKey::from_bytes(&[0x29u8; 32]);
        let pub_b64 = b64_enc(signing.verifying_key().as_bytes());
        let vault_id = "vault-ffi-delta";
        let device_id = "dev-1";
        let seq = 3u64;
        let prev = "genesis";
        let nonce = [0x11u8; 24];
        let aad = aad_string(vault_id, device_id, seq, prev);
        let cipher = XChaCha20Poly1305::new_from_slice(&sync_key).expect("cipher");
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: b"{}",
                    aad: aad.as_bytes(),
                },
            )
            .expect("enc");
        let mut sealed = Vec::with_capacity(24 + ct.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ct);

        let mut env = DeltaEnvelopeView {
            format_version: DELTA_FORMAT_VERSION,
            vault_id: vault_id.to_string(),
            device_id: device_id.to_string(),
            device_name: "Desktop".to_string(),
            public_key_b64: pub_b64.clone(),
            seq_no: seq,
            prev_hash: prev.to_string(),
            created_at: 1_700_000_000_000,
            ciphertext_b64: b64_enc(&sealed),
            delta_hash: String::new(),
            signature_b64: String::new(),
        };
        env.delta_hash = compute_delta_hash(&env, &sealed);
        let msg = signature_message(vault_id, device_id, seq, prev, &env.delta_hash);
        env.signature_b64 = b64_enc(&signing.sign(msg.as_bytes()).to_bytes());
        let json = serde_json::to_vec(&env).expect("json");

        unsafe {
            let ok_rc = av_delta_verify_envelope(
                json.as_ptr(),
                json.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                device_id.as_ptr(),
                device_id.len(),
                seq,
                pub_b64.as_ptr(),
                pub_b64.len(),
            );
            assert_eq!(ok_rc, AV_FFI_OK);

            let bad_seq_rc = av_delta_verify_envelope(
                json.as_ptr(),
                json.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                device_id.as_ptr(),
                device_id.len(),
                seq + 1,
                pub_b64.as_ptr(),
                pub_b64.len(),
            );
            assert_eq!(bad_seq_rc, AV_FFI_ERR_AUTH_OR_DECRYPT);
        }
    }
}
