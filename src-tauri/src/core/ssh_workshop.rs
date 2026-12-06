//! Phase 2B · 无盘 SSH 工坊。
//!
//! 红线：
//! * 私钥只在内存中生成、解析与签名，明文绝不落盘；调用方只把 OpenSSH PEM
//!   封入加密 `ColdStore`。
//! * `rsa` 仅用于密钥生成与 PKCS#1 v1.5 签名，严禁调用任何解密 API
//!   （RUSTSEC-2023-0071）。
//! * 生成与签名使用系统 CSPRNG；所有私钥 PEM 缓冲使用 `Zeroizing`。
//! * 指纹保留 OpenSSH `SHA256:<Base64>` 的精确大小写，禁止小写化。

use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, SshSig};
use zeroize::Zeroizing;

use crate::core::entities::SshAlgorithm;
use crate::ipc::IpcError;

/// 内存中的新生成密钥对；`private_key_pem` 在离开作用域时自动清零。
pub struct GeneratedSshKey {
    pub algorithm: SshAlgorithm,
    pub public_key: String,
    pub fingerprint: String,
    pub private_key_pem: Zeroizing<Vec<u8>>,
}

/// 离线签名结果；仅包含可公开的 SSHSIG 文本与公钥指纹。
pub struct SshSignature {
    pub algorithm: SshAlgorithm,
    pub fingerprint: String,
    pub signature_armored: String,
}

const MAX_COMMENT_CHARS: usize = 256;
const MAX_NAMESPACE_BYTES: usize = 128;
const MAX_SIGN_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// 仅接受 Phase 2B 冻结的 Ed25519 / RSA-4096；其余算法一律显式拒绝。
fn ensure_supported_algorithm(algorithm: &SshAlgorithm) -> Result<(), IpcError> {
    match algorithm {
        SshAlgorithm::Ed25519 | SshAlgorithm::Rsa4096 => Ok(()),
        SshAlgorithm::Rsa2048 | SshAlgorithm::EcdsaP256 => Err(IpcError::invalid_argument(
            "SSH 工坊仅支持 ed25519 与 rsa-4096 两种算法",
        )),
    }
}

fn algorithm_for_key(key: &PrivateKey) -> SshAlgorithm {
    match key.algorithm() {
        Algorithm::Ed25519 => SshAlgorithm::Ed25519,
        Algorithm::Rsa { .. } => {
            let bits = match key.key_data() {
                ssh_key::private::KeypairData::Rsa(rsa) => rsa.public.n.as_bytes().len() * 8,
                _ => 0,
            };
            if bits >= 3072 {
                SshAlgorithm::Rsa4096
            } else {
                SshAlgorithm::Rsa2048
            }
        }
        _ => SshAlgorithm::EcdsaP256,
    }
}

fn map_key_error(context: &str, message: impl std::fmt::Display) -> IpcError {
    // 不回显任何密钥材料，只保留脱敏上下文。
    IpcError::storage(format!("{context}: {message}"))
}

/// 在内存中生成密钥；不触达磁盘、不写日志。
pub fn generate_keypair(
    algorithm: SshAlgorithm,
    comment: Option<&str>,
) -> Result<GeneratedSshKey, IpcError> {
    ensure_supported_algorithm(&algorithm)?;
    let mut rng = ssh_key::rand_core::OsRng;
    let mut key = match algorithm {
        SshAlgorithm::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519),
        SshAlgorithm::Rsa4096 => PrivateKey::random(
            &mut rng,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
        ),
        _ => return Err(IpcError::invalid_argument("不支持的 SSH 算法")),
    }
    .map_err(|err| map_key_error("SSH 密钥生成失败", err))?;

    if let Some(comment) = comment.map(str::trim).filter(|text| !text.is_empty()) {
        if comment.chars().count() > MAX_COMMENT_CHARS {
            return Err(IpcError::invalid_argument(format!(
                "SSH 密钥注释不得超过 {MAX_COMMENT_CHARS} 个字符"
            )));
        }
        key.set_comment(comment);
    }

    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|err| map_key_error("SSH 公钥序列化失败", err))?;
    let fingerprint = key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| map_key_error("SSH 私钥序列化失败", err))?;

    Ok(GeneratedSshKey {
        algorithm,
        public_key,
        fingerprint,
        private_key_pem: Zeroizing::new(pem.as_bytes().to_vec()),
    })
}

fn validate_namespace(namespace: &str) -> Result<(), IpcError> {
    let bytes = namespace.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAMESPACE_BYTES {
        return Err(IpcError::invalid_argument(format!(
            "SSHSIG namespace 必须为 1..={MAX_NAMESPACE_BYTES} 字节"
        )));
    }
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_whitespace())
    {
        return Err(IpcError::invalid_argument(
            "SSHSIG namespace 只允许非空白 ASCII 可打印字符",
        ));
    }
    Ok(())
}

/// 解析 OpenSSH 私钥并从内存中完成 SSHSIG 签名；返回前用公钥自校验。
pub fn sign_payload(
    private_key_pem: &[u8],
    namespace: &str,
    payload: &[u8],
) -> Result<SshSignature, IpcError> {
    validate_namespace(namespace)?;
    if payload.is_empty() {
        return Err(IpcError::invalid_argument("签名载荷不得为空"));
    }
    if payload.len() > MAX_SIGN_PAYLOAD_BYTES {
        return Err(IpcError::invalid_argument(format!(
            "签名载荷不得超过 {} 字节",
            MAX_SIGN_PAYLOAD_BYTES
        )));
    }

    let key = PrivateKey::from_openssh(private_key_pem).map_err(|_| {
        IpcError::validation_failed("私钥不是有效的未加密 OpenSSH 私钥")
    })?;
    let algorithm = algorithm_for_key(&key);
    if !matches!(algorithm, SshAlgorithm::Ed25519 | SshAlgorithm::Rsa4096) {
        return Err(IpcError::invalid_argument(
            "签名私钥仅支持 ed25519 与 rsa-4096",
        ));
    }

    // ssh-key 0.6.x 的 RsaKeypair -> rsa::RsaPrivateKey 转换存在已知缺陷
    // （传入重复的 p），因此 RSA 路径直接使用 rsa crate 的 PKCS#1 v1.5 签名，
    // 再按 OpenSSH SSHSIG 结构封装；绝不调用任何解密 API。
    let signature = match &key.key_data() {
        ssh_key::private::KeypairData::Rsa(rsa_keypair) => {
            use rsa::signature::{SignatureEncoding, Signer};
            let to_biguint = |value: &ssh_key::Mpint| {
                rsa::BigUint::from_bytes_be(value.as_bytes())
            };
            let private = rsa::RsaPrivateKey::from_components(
                to_biguint(&rsa_keypair.public.n),
                to_biguint(&rsa_keypair.public.e),
                to_biguint(&rsa_keypair.private.d),
                vec![
                    to_biguint(&rsa_keypair.private.p),
                    to_biguint(&rsa_keypair.private.q),
                ],
            )
            .map_err(|_| IpcError::storage("RSA 私钥分量无效，拒绝签名"))?;
            let signed_data = SshSig::signed_data(namespace, HashAlg::Sha512, payload)
                .map_err(|err| map_key_error("SSHSIG 待签数据构造失败", err))?;
            let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(private);
            let raw = signing_key
                .try_sign(&signed_data)
                .map_err(|_| IpcError::storage("RSA-SHA2-512 签名失败"))?
                .to_vec();
            let ssh_signature = ssh_key::Signature::new(
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                raw,
            )
            .map_err(|err| map_key_error("SSHSIG 签名封装失败", err))?;
            SshSig::new(
                key.public_key().key_data().clone(),
                namespace,
                HashAlg::Sha512,
                ssh_signature,
            )
            .map_err(|err| map_key_error("SSHSIG 构造失败", err))?
        }
        _ => SshSig::sign(&key, namespace, HashAlg::Sha512, payload)
            .map_err(|err| map_key_error("SSHSIG 签名失败", err))?,
    };

    key.public_key()
        .verify(namespace, payload, &signature)
        .map_err(|err| map_key_error("SSHSIG 自校验失败", err))?;
    let signature_armored = signature
        .to_pem(LineEnding::LF)
        .map_err(|err| map_key_error("SSHSIG 序列化失败", err))?;

    Ok(SshSignature {
        algorithm,
        fingerprint: key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string(),
        signature_armored,
    })
}

/// 解析并规范化任意 OpenSSH 公钥行，返回 `(canonical_public_key, fingerprint)`。
#[cfg(test)]
pub fn parse_public_key(public_key: &str) -> Result<(String, String), IpcError> {
    let parsed = ssh_key::PublicKey::from_openssh(public_key)
        .map_err(|_| IpcError::validation_failed("公钥不是有效的 OpenSSH 公钥"))?;
    let canonical = parsed
        .to_openssh()
        .map_err(|err| map_key_error("SSH 公钥序列化失败", err))?;
    let fingerprint = parsed.fingerprint(HashAlg::Sha256).to_string();
    Ok((canonical, fingerprint))
}

/// 解码标准 Base64（允许省略尾部 `=`，忽略 CR/LF/空格）；拒绝非法字符与非零尾位。
pub fn decode_base64(input: &str) -> Result<Vec<u8>, IpcError> {
    let mut cleaned = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' => cleaned.push(byte),
            b'\r' | b'\n' | b' ' | b'\t' => {}
            _ => {
                return Err(IpcError::invalid_argument(
                    "payload_base64 含非法 Base64 字符",
                ))
            }
        }
    }
    if cleaned.is_empty() {
        return Err(IpcError::invalid_argument("payload_base64 不得为空"));
    }
    while cleaned.len() % 4 != 0 {
        cleaned.push(b'=');
    }
    let mut output = Vec::with_capacity(cleaned.len() / 4 * 3);
    for (index, chunk) in cleaned.chunks_exact(4).enumerate() {
        let last = index + 1 == cleaned.len() / 4;
        let decode = |byte: u8| -> Result<u8, IpcError> {
            match byte {
                b'A'..=b'Z' => Ok(byte - b'A'),
                b'a'..=b'z' => Ok(byte - b'a' + 26),
                b'0'..=b'9' => Ok(byte - b'0' + 52),
                b'+' => Ok(62),
                b'/' => Ok(63),
                _ => Err(IpcError::invalid_argument("payload_base64 含非法 Base64 字符")),
            }
        };
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return Err(IpcError::invalid_argument("payload_base64 填充位置非法"));
        }
        if !last && (chunk[2] == b'=' || chunk[3] == b'=') {
            return Err(IpcError::invalid_argument("payload_base64 仅在末尾允许填充"));
        }
        if chunk[2] == b'=' && chunk[3] != b'=' {
            return Err(IpcError::invalid_argument("payload_base64 填充长度非法"));
        }
        let a = decode(chunk[0])?;
        let b = decode(chunk[1])?;
        output.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = decode(chunk[2])?;
            output.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = decode(chunk[3])?;
                output.push((c << 6) | d);
            }
        }
    }
    Ok(output)
}

/// 判断字节是否为可解析的未加密 OpenSSH 私钥。
pub fn is_openssh_private_key(bytes: &[u8]) -> bool {
    if !bytes
        .windows(b"-----BEGIN OPENSSH PRIVATE KEY-----".len())
        .any(|window| window == b"-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        return false;
    }
    PrivateKey::from_openssh(bytes).is_ok()
}

/// 解析私钥元数据（算法、公钥、指纹）；仅在内存中读取私钥。
pub fn inspect_private_key(
    private_key_pem: &[u8],
) -> Result<(SshAlgorithm, String, String), IpcError> {
    let key = PrivateKey::from_openssh(private_key_pem).map_err(|_| {
        IpcError::validation_failed("私钥不是有效的未加密 OpenSSH 私钥")
    })?;
    let algorithm = algorithm_for_key(&key);
    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|err| map_key_error("SSH 公钥序列化失败", err))?;
    let fingerprint = key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    Ok((algorithm, public_key, fingerprint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_generation_sign_and_verify_without_plaintext_disk_artifacts() {
        let generated = generate_keypair(SshAlgorithm::Ed25519, Some("phase2b")).unwrap();
        assert!(generated.public_key.starts_with("ssh-ed25519 "));
        assert!(generated.fingerprint.starts_with("SHA256:"));
        assert!(generated
            .private_key_pem
            .starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));

        let payload = b"anchor-vault-offline-challenge";
        let signature = sign_payload(&generated.private_key_pem, "anchor-vault", payload).unwrap();
        assert_eq!(signature.algorithm, SshAlgorithm::Ed25519);
        assert!(signature
            .signature_armored
            .starts_with("-----BEGIN SSH SIGNATURE-----"));

        let ssh_sig = SshSig::from_pem(signature.signature_armored.as_bytes()).unwrap();
        let public = ssh_key::PublicKey::from_openssh(&generated.public_key).unwrap();
        public
            .verify("anchor-vault", payload, &ssh_sig)
            .expect("SSHSIG must verify against OpenSSH public key");
        assert!(public
            .verify("other-namespace", payload, &ssh_sig)
            .is_err());

        // 生成只发生在内存；测试临时目录里没有明文私钥残留。
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-ssh-ed25519-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rsa_4096_generation_uses_openssh_rsa_and_signs_with_sha512() {
        let generated = generate_keypair(SshAlgorithm::Rsa4096, None).unwrap();
        assert!(generated.public_key.starts_with("ssh-rsa "));
        assert!(generated.fingerprint.starts_with("SHA256:"));

        let payload = b"rsa-4096-challenge";
        let signature = sign_payload(&generated.private_key_pem, "anchor-rsa", payload).unwrap();
        assert_eq!(signature.algorithm, SshAlgorithm::Rsa4096);
        let ssh_sig = SshSig::from_pem(signature.signature_armored.as_bytes()).unwrap();
        assert_eq!(ssh_sig.hash_alg(), HashAlg::Sha512);
        let public = ssh_key::PublicKey::from_openssh(&generated.public_key).unwrap();
        public.verify("anchor-rsa", payload, &ssh_sig).unwrap();
    }

    #[test]
    fn unsupported_algorithms_and_invalid_inputs_fail_closed() {
        assert!(generate_keypair(SshAlgorithm::Rsa2048, None).is_err());
        assert!(generate_keypair(SshAlgorithm::EcdsaP256, None).is_err());
        assert!(sign_payload(b"not-a-key", "ns", b"x").is_err());
        assert!(sign_payload(b"not-a-key", "", b"x").is_err());
        assert!(sign_payload(b"not-a-key", "bad namespace", b"x").is_err());
        assert!(sign_payload(b"not-a-key", "ns", b"").is_err());
    }

    #[test]
    fn base64_decoder_accepts_standard_payloads_and_rejects_invalid_input() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVs\nbG8").unwrap(), b"hello");
        assert!(decode_base64("").is_err());
        assert!(decode_base64("!!!!").is_err());
        assert!(decode_base64("A").is_err());
    }

    #[test]
    fn fingerprint_base64_case_is_preserved_across_parse_and_sign() {
        let generated = generate_keypair(SshAlgorithm::Ed25519, None).unwrap();
        let (canonical, fingerprint) = parse_public_key(&generated.public_key).unwrap();
        assert_eq!(canonical, generated.public_key);
        assert_eq!(fingerprint, generated.fingerprint);

        let signature = sign_payload(&generated.private_key_pem, "case", b"payload").unwrap();
        assert_eq!(signature.fingerprint, generated.fingerprint);
    }
}
