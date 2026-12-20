//! 纯 Rust `.avdelta` 验签与解密校验器（零 Argon2id、零磁盘 IO、零网络）。
//!
//! 与桌面 `src-tauri/src/core/sync/delta.rs` 逐字节对齐：
//! * `DELTA_FORMAT_VERSION = 1`
//! * `HASH_DOMAIN = "avdelta-hash:v1"`
//! * `AAD_DOMAIN = "avdelta-aad:v1"`
//! * `SIGN_DOMAIN = "avdelta-sign:v1"`
//! * `ciphertext_b64` 解码后为 `[nonce: 24B XNonce][XChaCha20-Poly1305 ciphertext || 16B tag]`。

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::MobileFfiError;

pub const DELTA_FORMAT_VERSION: u32 = 1;
pub const HASH_DOMAIN: &str = "avdelta-hash:v1";
pub const AAD_DOMAIN: &str = "avdelta-aad:v1";
pub const SIGN_DOMAIN: &str = "avdelta-sign:v1";
pub const MAX_DELTA_ENVELOPE_BYTES: usize = 128 * 1024 * 1024;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaEnvelopeView {
    pub format_version: u32,
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub seq_no: u64,
    pub prev_hash: String,
    pub created_at: i64,
    pub ciphertext_b64: String,
    pub delta_hash: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDeltaMeta {
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub seq_no: u64,
    pub prev_hash: String,
    pub delta_hash: String,
    pub created_at: i64,
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 严格 RFC 4648 标准 Base64 解码（零额外 crate 依赖）。
fn base64_decode_strict(input: &str) -> Result<Vec<u8>, MobileFfiError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(MobileFfiError::FormatError("Base64 长度非 4 的倍数".to_string()));
    }
    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = decode_val(chunk[0])
            .ok_or_else(|| MobileFfiError::FormatError("Base64 包含非法字符".to_string()))?;
        let b = decode_val(chunk[1])
            .ok_or_else(|| MobileFfiError::FormatError("Base64 包含非法字符".to_string()))?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err(MobileFfiError::FormatError("Base64 填充非法".to_string()));
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(MobileFfiError::FormatError("Base64 填充非法".to_string()));
            }
            let c = decode_val(chunk[2])
                .ok_or_else(|| MobileFfiError::FormatError("Base64 包含非法字符".to_string()))?;
            if (c & 0x03) != 0 {
                return Err(MobileFfiError::FormatError("Base64 尾比特非零".to_string()));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = decode_val(chunk[2])
                .ok_or_else(|| MobileFfiError::FormatError("Base64 包含非法字符".to_string()))?;
            let d = decode_val(chunk[3])
                .ok_or_else(|| MobileFfiError::FormatError("Base64 包含非法字符".to_string()))?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

pub fn canonical_hash_header(envelope: &DeltaEnvelopeView) -> String {
    format!(
        "{HASH_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        envelope.format_version,
        envelope.vault_id,
        envelope.device_id,
        envelope.device_name,
        envelope.public_key_b64,
        envelope.seq_no,
        envelope.prev_hash,
        envelope.created_at
    )
}

pub fn compute_delta_hash(
    envelope: &DeltaEnvelopeView,
    ciphertext: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_hash_header(envelope).as_bytes());
    hasher.update(ciphertext);
    hex_encode_lower(&hasher.finalize())
}

pub fn aad_string(vault_id: &str, device_id: &str, seq_no: u64, prev_hash: &str) -> String {
    format!("{AAD_DOMAIN}\n{vault_id}\n{device_id}\n{seq_no}\n{prev_hash}")
}

pub fn signature_message(
    vault_id: &str,
    device_id: &str,
    seq_no: u64,
    prev_hash: &str,
    delta_hash: &str,
) -> String {
    format!("{SIGN_DOMAIN}\n{vault_id}\n{device_id}\n{seq_no}\n{prev_hash}\n{delta_hash}")
}

fn verify_ed25519(
    pubkey_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), MobileFfiError> {
    let pub_bytes = base64_decode_strict(pubkey_b64)?;
    let pub_arr: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("Ed25519 公钥长度非法".to_string()))?;
    let verifying = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("Ed25519 公钥无效".to_string()))?;
    let sig_bytes = base64_decode_strict(signature_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("Ed25519 签名长度非法".to_string()))?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying
        .verify(message, &sig)
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("Ed25519 签名验签失败".to_string()))
}

fn parse_and_verify_self(
    envelope_json: &[u8],
    expected_vault_id: &str,
    expected_device_id: &str,
    expected_seq: u64,
    expected_pubkey_b64: &str,
) -> Result<(DeltaEnvelopeView, Vec<u8>), MobileFfiError> {
    if envelope_json.is_empty() {
        return Err(MobileFfiError::InvalidArgument(
            "delta 信封 JSON 不能为空".to_string(),
        ));
    }
    if envelope_json.len() > MAX_DELTA_ENVELOPE_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(
            "delta 信封超出最大允许体积".to_string(),
        ));
    }
    let envelope: DeltaEnvelopeView = serde_json::from_slice(envelope_json)
        .map_err(|e| MobileFfiError::FormatError(format!("delta 信封 JSON 解析失败: {e}")))?;

    if envelope.format_version != DELTA_FORMAT_VERSION {
        return Err(MobileFfiError::FormatError(format!(
            "不支持的 delta 格式版本: {}",
            envelope.format_version
        )));
    }
    if envelope.vault_id != expected_vault_id
        || envelope.device_id != expected_device_id
        || envelope.seq_no != expected_seq
    {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "delta 头部 vault_id/device_id/seq_no 不匹配".to_string(),
        ));
    }
    if envelope.public_key_b64 != expected_pubkey_b64 {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "delta 公钥与已信任对端不一致".to_string(),
        ));
    }
    let ciphertext = base64_decode_strict(&envelope.ciphertext_b64)?;
    let recomputed = compute_delta_hash(&envelope, &ciphertext);
    if recomputed != envelope.delta_hash {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "delta_hash 与头部/密文不一致".to_string(),
        ));
    }
    let msg = signature_message(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
        &envelope.delta_hash,
    );
    verify_ed25519(&envelope.public_key_b64, msg.as_bytes(), &envelope.signature_b64)?;
    Ok((envelope, ciphertext))
}

/// 校验 `.avdelta` 信封格式、身份、序号、`delta_hash` 与 Ed25519 签名（不解密载荷）。
pub fn verify_delta_envelope_json(
    envelope_json: &[u8],
    expected_vault_id: &str,
    expected_device_id: &str,
    expected_seq: u64,
    expected_pubkey_b64: &str,
) -> Result<VerifiedDeltaMeta, MobileFfiError> {
    let (envelope, _ciphertext) = parse_and_verify_self(
        envelope_json,
        expected_vault_id,
        expected_device_id,
        expected_seq,
        expected_pubkey_b64,
    )?;
    Ok(VerifiedDeltaMeta {
        vault_id: envelope.vault_id,
        device_id: envelope.device_id,
        device_name: envelope.device_name,
        seq_no: envelope.seq_no,
        prev_hash: envelope.prev_hash,
        delta_hash: envelope.delta_hash,
        created_at: envelope.created_at,
    })
}

/// 校验前驱哈希链 + 验签 + XChaCha20-Poly1305 解密返回明文载荷 JSON 字节（`Zeroizing` 自动清零）。
pub fn decrypt_verified_delta_json(
    envelope_json: &[u8],
    sync_key: &[u8; 32],
    expected_vault_id: &str,
    expected_device_id: &str,
    expected_seq: u64,
    expected_prev_hash: &str,
    expected_pubkey_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, MobileFfiError> {
    let (envelope, sealed) = parse_and_verify_self(
        envelope_json,
        expected_vault_id,
        expected_device_id,
        expected_seq,
        expected_pubkey_b64,
    )?;
    if envelope.prev_hash != expected_prev_hash {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "delta prev_hash 哈希链不连续或已篡改".to_string(),
        ));
    }
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(MobileFfiError::FormatError(
            "delta 密文长度不足".to_string(),
        ));
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let aad = aad_string(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(sync_key)
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("sync_key 初始化失败".to_string()))?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("delta AEAD 解密失败".to_string()))?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn base64_encode_std(input: &[u8]) -> String {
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
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn build_signed_envelope(
        sync_key: &[u8; 32],
        signing: &SigningKey,
        payload_bytes: &[u8],
    ) -> (Vec<u8>, String) {
        let vault_id = "vault-delta-verify-1";
        let device_id = "dev-desktop-1";
        let seq_no = 1u64;
        let prev_hash = "genesis";
        let pub_b64 = base64_encode_std(signing.verifying_key().as_bytes());
        let nonce = [0x21u8; NONCE_LEN];
        let aad = aad_string(vault_id, device_id, seq_no, prev_hash);
        let cipher = XChaCha20Poly1305::new_from_slice(sync_key).expect("cipher");
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: payload_bytes,
                    aad: aad.as_bytes(),
                },
            )
            .expect("encrypt");
        let mut sealed = Vec::with_capacity(NONCE_LEN + ct.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ct);

        let mut env = DeltaEnvelopeView {
            format_version: DELTA_FORMAT_VERSION,
            vault_id: vault_id.to_string(),
            device_id: device_id.to_string(),
            device_name: "Desktop".to_string(),
            public_key_b64: pub_b64.clone(),
            seq_no,
            prev_hash: prev_hash.to_string(),
            created_at: 1_700_000_000_000,
            ciphertext_b64: base64_encode_std(&sealed),
            delta_hash: String::new(),
            signature_b64: String::new(),
        };
        env.delta_hash = compute_delta_hash(&env, &sealed);
        let sig_msg = signature_message(
            &env.vault_id,
            &env.device_id,
            env.seq_no,
            &env.prev_hash,
            &env.delta_hash,
        );
        env.signature_b64 = base64_encode_std(&signing.sign(sig_msg.as_bytes()).to_bytes());
        (serde_json::to_vec(&env).expect("json"), pub_b64)
    }

    #[test]
    fn verify_and_decrypt_delta_roundtrip_and_tamper_rejection() {
        let sync_key = [0x77u8; 32];
        let signing = SigningKey::from_bytes(&[0x33u8; 32]);
        let other_signing = SigningKey::from_bytes(&[0x44u8; 32]);
        let other_pub = base64_encode_std(other_signing.verifying_key().as_bytes());
        let plaintext = br#"{"ops":[],"blobs":[]}"#;

        let (json, pub_b64) = build_signed_envelope(&sync_key, &signing, plaintext);

        let meta = verify_delta_envelope_json(
            &json,
            "vault-delta-verify-1",
            "dev-desktop-1",
            1,
            &pub_b64,
        )
        .expect("verify ok");
        assert_eq!(meta.seq_no, 1);
        assert_eq!(meta.prev_hash, "genesis");

        let decrypted = decrypt_verified_delta_json(
            &json,
            &sync_key,
            "vault-delta-verify-1",
            "dev-desktop-1",
            1,
            "genesis",
            &pub_b64,
        )
        .expect("decrypt ok");
        assert_eq!(decrypted.as_slice(), plaintext);

        // 错公钥必拒
        assert!(matches!(
            verify_delta_envelope_json(&json, "vault-delta-verify-1", "dev-desktop-1", 1, &other_pub),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));
        // 错 prev_hash 必拒
        assert!(matches!(
            decrypt_verified_delta_json(
                &json,
                &sync_key,
                "vault-delta-verify-1",
                "dev-desktop-1",
                1,
                "wrong-prev",
                &pub_b64
            ),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));
        // 篡改密文必拒
        let mut tampered: DeltaEnvelopeView = serde_json::from_slice(&json).expect("parse");
        let mut raw_ct = base64_decode_strict(&tampered.ciphertext_b64).expect("b64");
        let last = raw_ct.len() - 1;
        raw_ct[last] ^= 0x80;
        tampered.ciphertext_b64 = base64_encode_std(&raw_ct);
        let tampered_json = serde_json::to_vec(&tampered).expect("serialize");
        assert!(matches!(
            verify_delta_envelope_json(
                &tampered_json,
                "vault-delta-verify-1",
                "dev-desktop-1",
                1,
                &pub_b64
            ),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));
    }
}
