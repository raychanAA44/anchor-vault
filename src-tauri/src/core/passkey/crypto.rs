//! 原生 Passkey 密码学内核：ES256 (P-256) / EdDSA (Ed25519) 密钥生成、PKCS#8 编解码、
//! COSE 公钥编码、WebAuthn Level 3 断言签名与验签，以及 `AVPK1\0` 冷块负载封装（blob_kind = 6）。

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const COSE_ALG_ES256: i16 = -7;
pub const COSE_ALG_EDDSA: i16 = -8;

pub const PASSKEY_BLOB_KIND: u8 = 6;
pub const PASSKEY_BLOB_MAGIC: &[u8; 6] = b"AVPK1\0";
const PASSKEY_BLOB_VERSION: u8 = 1;
const PASSKEY_BLOB_HEADER_LEN: usize = 6 + 1 + 1 + 2 + 4;
pub const PASSKEY_BLOB_MIME: &str = "application/vnd.anchor-vault.passkey-private-key";

/// WebAuthn authenticatorData flags（Level 3）。
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    Es256,
    EdDsa,
}

impl PasskeyAlgorithm {
    pub fn from_cose_alg(cose_alg: i16) -> Result<Self, String> {
        match cose_alg {
            COSE_ALG_ES256 => Ok(Self::Es256),
            COSE_ALG_EDDSA => Ok(Self::EdDsa),
            other => Err(format!("不支持的 COSE 算法: {other}")),
        }
    }

    pub fn cose_alg(self) -> i16 {
        match self {
            Self::Es256 => COSE_ALG_ES256,
            Self::EdDsa => COSE_ALG_EDDSA,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

#[derive(Debug)]
pub struct GeneratedPasskeyKey {
    pub algorithm: PasskeyAlgorithm,
    pub pkcs8_der: Zeroizing<Vec<u8>>,
    pub spki_der: Vec<u8>,
    pub public_key_raw: Vec<u8>,
    pub cose_public_key: Vec<u8>,
}

pub fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64u_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.contains('=') {
        URL_SAFE
            .decode(text)
            .map_err(|_| "Base64URL 解码失败".to_string())
    } else {
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| "Base64URL 解码失败".to_string())
    }
}

pub fn sha256_32(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 生成指定算法的 Passkey 密钥对，并输出标准 PKCS#8 DER、SPKI DER、原始公钥与 COSE_Key 字节。
pub fn generate_key(alg: PasskeyAlgorithm) -> Result<GeneratedPasskeyKey, String> {
    match alg {
        PasskeyAlgorithm::Es256 => {
            use p256::ecdsa::{SigningKey, VerifyingKey};
            use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};

            let signing = SigningKey::random(&mut OsRng);
            let pkcs8 = signing
                .to_pkcs8_der()
                .map_err(|err| format!("ES256 PKCS#8 编码失败: {err}"))?;
            let pkcs8_der = Zeroizing::new(pkcs8.as_bytes().to_vec());
            let verifying = VerifyingKey::from(&signing);
            let spki = verifying
                .to_public_key_der()
                .map_err(|err| format!("ES256 SPKI 编码失败: {err}"))?;
            let point = verifying.to_encoded_point(false);
            let public_key_raw = point.as_bytes().to_vec();
            let cose_public_key = cose_es256_public_key(&public_key_raw)?;
            Ok(GeneratedPasskeyKey {
                algorithm: alg,
                pkcs8_der,
                spki_der: spki.as_bytes().to_vec(),
                public_key_raw,
                cose_public_key,
            })
        }
        PasskeyAlgorithm::EdDsa => {
            use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
            use ed25519_dalek::SigningKey;

            let signing = SigningKey::generate(&mut OsRng);
            let pkcs8 = signing
                .to_pkcs8_der()
                .map_err(|err| format!("EdDSA PKCS#8 编码失败: {err}"))?;
            let pkcs8_der = Zeroizing::new(pkcs8.as_bytes().to_vec());
            let verifying = signing.verifying_key();
            let spki = verifying
                .to_public_key_der()
                .map_err(|err| format!("EdDSA SPKI 编码失败: {err}"))?;
            let public_key_raw = verifying.to_bytes().to_vec();
            let cose_public_key = cose_ed25519_public_key(&public_key_raw)?;
            Ok(GeneratedPasskeyKey {
                algorithm: alg,
                pkcs8_der,
                spki_der: spki.as_bytes().to_vec(),
                public_key_raw,
                cose_public_key,
            })
        }
    }
}

/// 从 PKCS#8 DER 推断密钥算法；无法被标准 P-256 / Ed25519 解析的畸形私钥直接拒绝。
pub fn infer_algorithm_from_pkcs8(pkcs8_der: &[u8]) -> Result<PasskeyAlgorithm, String> {
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;

    if p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8_der).is_ok() {
        return Ok(PasskeyAlgorithm::Es256);
    }
    if ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8_der).is_ok() {
        return Ok(PasskeyAlgorithm::EdDsa);
    }
    Err("畸形或不支持的 PKCS#8 私钥".to_string())
}

pub fn spki_from_pkcs8(alg: PasskeyAlgorithm, pkcs8_der: &[u8]) -> Result<Vec<u8>, String> {
    match alg {
        PasskeyAlgorithm::Es256 => {
            use p256::pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
            let signing = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "ES256 PKCS#8 解析失败".to_string())?;
            let verifying = p256::ecdsa::VerifyingKey::from(&signing);
            verifying
                .to_public_key_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|err| format!("ES256 SPKI 编码失败: {err}"))
        }
        PasskeyAlgorithm::EdDsa => {
            use ed25519_dalek::pkcs8::DecodePrivateKey as _;
            let signing = ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "EdDSA PKCS#8 解析失败".to_string())?;
            encode_ed25519_spki(&signing)
        }
    }
}

/// Ed25519 公钥 SPKI 编码（`EncodePublicKey` trait 仅用于 `VerifyingKey`，此处隔离 trait 导入冲突）。
fn encode_ed25519_spki(signing: &ed25519_dalek::SigningKey) -> Result<Vec<u8>, String> {
    use ed25519_dalek::pkcs8::EncodePublicKey as _;
    signing
        .verifying_key()
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|err| format!("EdDSA SPKI 编码失败: {err}"))
}

/// 从 PKCS#8 DER 得到原始公钥（P-256 未压缩 65B / Ed25519 32B）。
pub fn public_key_raw_from_pkcs8(
    alg: PasskeyAlgorithm,
    pkcs8_der: &[u8],
) -> Result<Vec<u8>, String> {
    match alg {
        PasskeyAlgorithm::Es256 => {
            use p256::pkcs8::DecodePrivateKey as _;
            let signing = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "ES256 PKCS#8 解析失败".to_string())?;
            let verifying = p256::ecdsa::VerifyingKey::from(&signing);
            Ok(verifying.to_encoded_point(false).as_bytes().to_vec())
        }
        PasskeyAlgorithm::EdDsa => {
            use ed25519_dalek::pkcs8::DecodePrivateKey as _;
            let signing = ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "EdDSA PKCS#8 解析失败".to_string())?;
            Ok(signing.verifying_key().to_bytes().to_vec())
        }
    }
}

/// 解析 CXF passkey `key` 字段（PKCS#8 DER 的 Base64URL 编码），并校验算法一致性。
pub fn parse_cxf_private_key(
    key_b64u: &str,
    declared_alg: Option<i16>,
) -> Result<(PasskeyAlgorithm, Zeroizing<Vec<u8>>, Vec<u8>), String> {
    let decoded = b64u_decode(key_b64u)?;
    if decoded.is_empty() {
        return Err("passkey 私钥为空".to_string());
    }
    let pkcs8_der = Zeroizing::new(decoded);
    let inferred = infer_algorithm_from_pkcs8(pkcs8_der.as_slice())?;
    if let Some(declared) = declared_alg {
        let declared_alg_enum = PasskeyAlgorithm::from_cose_alg(declared)?;
        if declared_alg_enum != inferred {
            return Err("声明 cose_alg 与 PKCS#8 私钥算法不一致".to_string());
        }
    }
    let spki = spki_from_pkcs8(inferred, pkcs8_der.as_slice())?;
    Ok((inferred, pkcs8_der, spki))
}

pub fn pkcs8_b64u_from_der(pkcs8_der: &[u8]) -> String {
    b64u_encode(pkcs8_der)
}

/// WebAuthn Level 3 authenticatorData：rpIdHash(32) || flags(1) || signCount(4 BE)。
pub fn build_authenticator_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let rp_id_hash = sha256_32(rp_id.as_bytes());
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&rp_id_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

pub fn webauthn_flags(
    user_present: bool,
    user_verified: bool,
    backup_eligible: bool,
    backup_state: bool,
) -> u8 {
    let mut flags = 0u8;
    if user_present {
        flags |= FLAG_UP;
    }
    if user_verified {
        flags |= FLAG_UV;
    }
    if backup_eligible {
        flags |= FLAG_BE;
    }
    if backup_state {
        flags |= FLAG_BS;
    }
    flags
}

/// 标准 WebAuthn clientDataJSON 字节（键顺序不敏感，编码为紧凑 UTF-8 JSON）。
pub fn build_client_data_json(ceremony_type: &str, challenge: &str, origin: &str) -> Vec<u8> {
    let value = serde_json::json!({
        "type": ceremony_type,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    });
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec())
}

/// WebAuthn 签名输入：`authenticatorData || SHA-256(clientDataJSON)`。
pub fn assertion_signature_input(authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let client_hash = sha256_32(client_data_json);
    let mut out = Vec::with_capacity(authenticator_data.len() + 32);
    out.extend_from_slice(authenticator_data);
    out.extend_from_slice(&client_hash);
    out
}

/// 用 PKCS#8 私钥签发 WebAuthn 断言：ES256 返回 ASN.1 DER，EdDSA 返回 64 字节原始签名。
pub fn sign_assertion(
    alg: PasskeyAlgorithm,
    pkcs8_der: &[u8],
    signature_input: &[u8],
) -> Result<Vec<u8>, String> {
    match alg {
        PasskeyAlgorithm::Es256 => {
            use p256::ecdsa::signature::Signer;
            use p256::ecdsa::{Signature, SigningKey};
            use p256::pkcs8::DecodePrivateKey as _;

            let signing = SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "ES256 PKCS#8 解析失败".to_string())?;
            let signature: Signature = signing.sign(signature_input);
            Ok(signature.to_der().as_bytes().to_vec())
        }
        PasskeyAlgorithm::EdDsa => {
            use ed25519_dalek::pkcs8::DecodePrivateKey as _;
            use ed25519_dalek::{Signer, SigningKey};

            let signing = SigningKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| "EdDSA PKCS#8 解析失败".to_string())?;
            let signature = signing.sign(signature_input);
            Ok(signature.to_bytes().to_vec())
        }
    }
}

/// 独立验签入口：使用原始公钥验证 WebAuthn 断言签名（供自测与调用方复验）。
pub fn verify_signature(
    alg: PasskeyAlgorithm,
    public_key_raw: &[u8],
    signature_input: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match alg {
        PasskeyAlgorithm::Es256 => {
            use p256::ecdsa::signature::Verifier;
            use p256::ecdsa::{Signature, VerifyingKey};

            let verifying = VerifyingKey::from_sec1_bytes(public_key_raw)
                .map_err(|_| "ES256 公钥解析失败".to_string())?;
            let sig = Signature::from_der(signature)
                .map_err(|_| "ES256 DER 签名解析失败".to_string())?;
            verifying
                .verify(signature_input, &sig)
                .map_err(|_| "ES256 验签失败".to_string())
        }
        PasskeyAlgorithm::EdDsa => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};

            let key_bytes: [u8; 32] = public_key_raw
                .try_into()
                .map_err(|_| "EdDSA 公钥长度必须为 32 字节".to_string())?;
            let verifying = VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| "EdDSA 公钥解析失败".to_string())?;
            let sig = Signature::from_slice(signature)
                .map_err(|_| "EdDSA 签名长度必须为 64 字节".to_string())?;
            verifying
                .verify(signature_input, &sig)
                .map_err(|_| "EdDSA 验签失败".to_string())
        }
    }
}

/// 冷块负载封装：`"AVPK1\0" | version(1) | blob_kind=6(1) | cose_alg(2 BE) | pkcs8_len(4 BE) | pkcs8_der`。
pub fn wrap_private_key_blob(alg: PasskeyAlgorithm, pkcs8_der: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Vec::with_capacity(PASSKEY_BLOB_HEADER_LEN + pkcs8_der.len());
    out.extend_from_slice(PASSKEY_BLOB_MAGIC);
    out.push(PASSKEY_BLOB_VERSION);
    out.push(PASSKEY_BLOB_KIND);
    out.extend_from_slice(&alg.cose_alg().to_be_bytes());
    out.extend_from_slice(&(pkcs8_der.len() as u32).to_be_bytes());
    out.extend_from_slice(pkcs8_der);
    Zeroizing::new(out)
}

pub fn blob_header_kind(payload: &[u8]) -> Result<u8, String> {
    if payload.len() < PASSKEY_BLOB_HEADER_LEN {
        return Err("Passkey 冷块负载过短".to_string());
    }
    if &payload[..6] != PASSKEY_BLOB_MAGIC {
        return Err("Passkey 冷块魔数不匹配".to_string());
    }
    if payload[6] != PASSKEY_BLOB_VERSION {
        return Err("Passkey 冷块版本不受支持".to_string());
    }
    Ok(payload[7])
}

/// 解包 Passkey 冷块负载，校验头、blob_kind=6 与 PKCS#8 长度，返回算法与可零化私钥 DER。
pub fn unwrap_private_key_blob(
    payload: &[u8],
) -> Result<(PasskeyAlgorithm, Zeroizing<Vec<u8>>), String> {
    let kind = blob_header_kind(payload)?;
    if kind != PASSKEY_BLOB_KIND {
        return Err(format!("冷块 blob_kind 非 {PASSKEY_BLOB_KIND}: {kind}"));
    }
    if payload.len() < PASSKEY_BLOB_HEADER_LEN {
        return Err("Passkey 冷块头部不完整".to_string());
    }
    let alg_i16 = i16::from_be_bytes([payload[8], payload[9]]);
    let alg = PasskeyAlgorithm::from_cose_alg(alg_i16)?;
    let len = u32::from_be_bytes([payload[10], payload[11], payload[12], payload[13]]) as usize;
    let der_bytes = &payload[PASSKEY_BLOB_HEADER_LEN..];
    if der_bytes.len() != len {
        return Err("Passkey 冷块声明长度与实际不一致".to_string());
    }
    let pkcs8_der = Zeroizing::new(der_bytes.to_vec());
    // 解析校验私钥与声明算法一致，畸形 PKCS#8 直接拒绝。
    let inferred = infer_algorithm_from_pkcs8(pkcs8_der.as_slice())?;
    if inferred != alg {
        return Err("Passkey 冷块声明算法与 PKCS#8 不一致".to_string());
    }
    Ok((alg, pkcs8_der))
}

/// COSE_Key（EC2, P-256）最小确定性 CBOR 编码：{1:2, 3:-7, -1:1, -2:x, -3:y}。
pub fn cose_es256_public_key(public_key_raw: &[u8]) -> Result<Vec<u8>, String> {
    if public_key_raw.len() != 65 || public_key_raw[0] != 0x04 {
        return Err("P-256 公钥必须为 65 字节未压缩 SEC1 点".to_string());
    }
    let x = &public_key_raw[1..33];
    let y = &public_key_raw[33..65];
    let mut entries: Vec<(i64, CborValue)> = vec![
        (1, CborValue::Int(2)), // kty: EC2
        (3, CborValue::Int(COSE_ALG_ES256 as i64)),
        (-1, CborValue::Int(1)), // crv: P-256
        (-2, CborValue::Bytes(x.to_vec())),
        (-3, CborValue::Bytes(y.to_vec())),
    ];
    entries.sort_by_key(|(k, _)| *k);
    Ok(encode_cbor_map(&entries))
}

/// COSE_Key（OKP, Ed25519）最小确定性 CBOR 编码：{1:1, 3:-8, -1:6, -2:x}。
pub fn cose_ed25519_public_key(public_key_raw: &[u8]) -> Result<Vec<u8>, String> {
    if public_key_raw.len() != 32 {
        return Err("Ed25519 公钥必须为 32 字节".to_string());
    }
    let mut entries: Vec<(i64, CborValue)> = vec![
        (1, CborValue::Int(1)), // kty: OKP
        (3, CborValue::Int(COSE_ALG_EDDSA as i64)),
        (-1, CborValue::Int(6)), // crv: Ed25519
        (-2, CborValue::Bytes(public_key_raw.to_vec())),
    ];
    entries.sort_by_key(|(k, _)| *k);
    Ok(encode_cbor_map(&entries))
}

enum CborValue {
    Int(i64),
    Bytes(Vec<u8>),
}

fn cbor_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if value < 24 {
        out.push(prefix | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_cbor_map(entries: &[(i64, CborValue)]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(5, entries.len() as u64, &mut out);
    for (key, value) in entries {
        encode_cbor_int(*key, &mut out);
        match value {
            CborValue::Int(v) => encode_cbor_int(*v, &mut out),
            CborValue::Bytes(bytes) => {
                cbor_head(2, bytes.len() as u64, &mut out);
                out.extend_from_slice(bytes);
            }
        }
    }
    out
}

fn encode_cbor_int(value: i64, out: &mut Vec<u8>) {
    if value >= 0 {
        cbor_head(0, value as u64, out);
    } else {
        // CBOR 负整数编码为 major 1，参数为 -1 - value。
        let encoded = (-1i128 - value as i128) as u64;
        cbor_head(1, encoded, out);
    }
}
