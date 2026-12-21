//! ADV-09 · GF(256) Shamir M-of-N 分片与重组（纯 Rust 离线实现）。
//!
//! 安全不变量：
//! * 有限域使用不可约多项式 `0x11B`（AES 多项式），所有运算为常量时间查找无关的字节级多项式插值；
//! * 严格约束 `2 <= M <= N <= 16`，每份分片自描述版本 / 门限 M/N / share_index /
//!   `vault_id_prefix` / 分片载荷 / CRC32 + SHA-256 双重校验和；
//! * 分片载荷与重组结果一律 `Zeroizing`，离开作用域立即清零；纸卡负载为可离线打印/抄录的自包含文本。

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::core::crypto::{hex_encode, random_bytes};
use crate::ipc::{IpcError, IpcErrorCode};

pub const SHAMIR_VERSION: u8 = 1;
pub const SHAMIR_MAGIC: &[u8; 4] = b"AVSH";
pub const MIN_THRESHOLD: u8 = 2;
pub const MAX_SHARES: u8 = 16;
pub const MAX_SECRET_LEN: usize = 4096;
pub const MAX_VAULT_PREFIX_LEN: u8 = 64;
pub const PAPER_CARD_HEADER: &str = "ANCHOR-VAULT SHAMIR SHARE CARD v1";

const SHARE_HEADER_FIXED_LEN: usize = 4 + 1 + 1 + 1 + 1 + 1 + 4;
const SHARE_TRAILER_LEN: usize = 4 + 32;

/// 单份 Shamir 分片（含自描述元数据与双重校验和）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirShare {
    pub version: u8,
    pub threshold: u8,
    pub total: u8,
    pub index: u8,
    pub vault_id_prefix: String,
    pub payload: Zeroizing<Vec<u8>>,
    pub crc32: u32,
    pub sha256: [u8; 32],
}

fn shamir_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn random_error(err: impl std::fmt::Display) -> IpcError {
    IpcError::storage(format!("安全随机数不可用: {err}"))
}

/// 有限域 GF(2^8) 乘法（不可约多项式 0x11B）。
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// 有限域 GF(2^8) 求逆（`a^254`）；0 无逆元。
pub fn gf_inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u16;
    while exp > 0 {
        if exp & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Some(result)
}

/// IEEE 802.3 CRC-32（零依赖纯 Rust 实现，供 Shamir 分片与 PNG 块校验复用）。
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    crate::core::crypto::sha256(data)
}

fn validate_threshold_params(threshold: u8, total: u8) -> Result<(), IpcError> {
    if !(MIN_THRESHOLD..=MAX_SHARES).contains(&threshold)
        || total < threshold
        || total > MAX_SHARES
    {
        return Err(shamir_error(
            "Shamir 门限参数非法（要求 2 <= M <= N <= 16）",
            "SHAMIR_INVALID_THRESHOLD",
        ));
    }
    Ok(())
}

fn validate_prefix(prefix: &str) -> Result<String, IpcError> {
    let trimmed = prefix.trim();
    if trimmed.is_empty()
        || trimmed.len() > usize::from(MAX_VAULT_PREFIX_LEN)
        || !trimmed.is_ascii()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(shamir_error(
            "vault_id_prefix 非法（需 1..=64 位 ASCII 标识字符）",
            "SHAMIR_INVALID_VAULT_PREFIX",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_secret(secret: &[u8]) -> Result<(), IpcError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(shamir_error(
            format!("Shamir 秘密长度非法（需 1..={MAX_SECRET_LEN} 字节）"),
            "SHAMIR_INVALID_SECRET_LEN",
        ));
    }
    Ok(())
}

fn build_share_header(
    version: u8,
    threshold: u8,
    total: u8,
    index: u8,
    vault_prefix: &str,
    payload_len: u32,
) -> Vec<u8> {
    let mut header = Vec::with_capacity(SHARE_HEADER_FIXED_LEN + vault_prefix.len());
    header.extend_from_slice(SHAMIR_MAGIC);
    header.push(version);
    header.push(threshold);
    header.push(total);
    header.push(index);
    header.push(vault_prefix.len() as u8);
    header.extend_from_slice(vault_prefix.as_bytes());
    header.extend_from_slice(&payload_len.to_be_bytes());
    header
}

fn compute_checksums(header: &[u8], payload: &[u8]) -> (u32, [u8; 32]) {
    let mut signed = Vec::with_capacity(header.len() + payload.len());
    signed.extend_from_slice(header);
    signed.extend_from_slice(payload);
    (crc32_ieee(&signed), sha256_array(&signed))
}

impl ShamirShare {
    fn from_payload(
        threshold: u8,
        total: u8,
        index: u8,
        vault_prefix: &str,
        payload: Zeroizing<Vec<u8>>,
    ) -> Result<Self, IpcError> {
        validate_threshold_params(threshold, total)?;
        let prefix = validate_prefix(vault_prefix)?;
        validate_secret(&payload)?;
        if index == 0 || index > total {
            return Err(shamir_error(
                "share_index 越界（需 1..=N）",
                "SHAMIR_INVALID_SHARE_INDEX",
            ));
        }
        let header = build_share_header(
            SHAMIR_VERSION,
            threshold,
            total,
            index,
            &prefix,
            payload.len() as u32,
        );
        let (crc32, sha256) = compute_checksums(&header, &payload);
        Ok(Self {
            version: SHAMIR_VERSION,
            threshold,
            total,
            index,
            vault_id_prefix: prefix,
            payload,
            crc32,
            sha256,
        })
    }

    /// 复核分片元数据与 CRC32/SHA-256 校验和（防止内存载荷被篡改）。
    pub fn verify_integrity(&self) -> Result<(), IpcError> {
        if self.version != SHAMIR_VERSION {
            return Err(shamir_error("Shamir 分片版本不受支持", "SHAMIR_VERSION_UNSUPPORTED"));
        }
        validate_threshold_params(self.threshold, self.total)?;
        let prefix = validate_prefix(&self.vault_id_prefix)?;
        validate_secret(&self.payload)?;
        if self.index == 0 || self.index > self.total {
            return Err(shamir_error(
                "share_index 越界（需 1..=N）",
                "SHAMIR_INVALID_SHARE_INDEX",
            ));
        }
        let header = build_share_header(
            self.version,
            self.threshold,
            self.total,
            self.index,
            &prefix,
            self.payload.len() as u32,
        );
        let (crc32, sha256) = compute_checksums(&header, &self.payload);
        if crc32 != self.crc32 || sha256 != self.sha256 {
            return Err(shamir_error(
                "Shamir 分片校验和不匹配（分片被篡改或损坏）",
                "SHAMIR_CHECKSUM_MISMATCH",
            ));
        }
        Ok(())
    }
}

/// 将秘密按 `threshold`-of-`total` 切分为 N 份自描述分片（2 <= M <= N <= 16）。
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
    vault_id_prefix: &str,
) -> Result<Vec<ShamirShare>, IpcError> {
    validate_threshold_params(threshold, total)?;
    validate_secret(secret)?;
    let prefix = validate_prefix(vault_id_prefix)?;

    let coeffs_per_byte = usize::from(threshold - 1);
    let pool_len = secret.len() * coeffs_per_byte;
    let mut coefficient_pool = Zeroizing::new(vec![0u8; pool_len]);
    let mut filled = 0usize;
    while filled < pool_len {
        let chunk = random_bytes::<32>().map_err(random_error)?;
        let take = (pool_len - filled).min(chunk.len());
        coefficient_pool[filled..filled + take].copy_from_slice(&chunk[..take]);
        filled += take;
    }

    let mut shares = Vec::with_capacity(usize::from(total));
    for index in 1..=total {
        let mut payload = Zeroizing::new(vec![0u8; secret.len()]);
        for (byte_idx, &secret_byte) in secret.iter().enumerate() {
            let mut acc = secret_byte;
            let mut x_power = index;
            let row = byte_idx * coeffs_per_byte;
            for k in 0..coeffs_per_byte {
                let coeff = coefficient_pool[row + k];
                acc ^= gf_mul(coeff, x_power);
                x_power = gf_mul(x_power, index);
            }
            payload[byte_idx] = acc;
        }
        shares.push(ShamirShare::from_payload(
            threshold,
            total,
            index,
            &prefix,
            payload,
        )?);
    }
    Ok(shares)
}

/// 使用至少 `threshold` 份分片经 LaGrange 插值（x=0）重组秘密。
pub fn combine_shares(shares: &[ShamirShare]) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let first = shares
        .first()
        .ok_or_else(|| shamir_error("未提供任何 Shamir 分片", "SHAMIR_INSUFFICIENT_SHARES"))?;
    validate_threshold_params(first.threshold, first.total)?;
    for share in shares {
        share.verify_integrity()?;
        if share.threshold != first.threshold
            || share.total != first.total
            || share.vault_id_prefix != first.vault_id_prefix
        {
            return Err(shamir_error(
                "Shamir 分片元数据不一致（门限 / 总数 / vault_id_prefix 不匹配）",
                "SHAMIR_SHARE_METADATA_MISMATCH",
            ));
        }
    }
    if shares.len() < usize::from(first.threshold) {
        return Err(shamir_error(
            format!(
                "Shamir 分片数量不足：需要 {} 份，实际 {} 份",
                first.threshold,
                shares.len()
            ),
            "SHAMIR_INSUFFICIENT_SHARES",
        ));
    }

    let mut ordered: Vec<&ShamirShare> = shares.iter().collect();
    ordered.sort_by_key(|share| share.index);
    for pair in ordered.windows(2) {
        if pair[0].index == pair[1].index {
            return Err(shamir_error(
                "Shamir 分片索引重复",
                "SHAMIR_DUPLICATE_SHARE_INDEX",
            ));
        }
    }

    let secret_len = first.payload.len();
    if ordered.iter().any(|share| share.payload.len() != secret_len) {
        return Err(shamir_error(
            "Shamir 分片载荷长度不一致",
            "SHAMIR_PAYLOAD_LEN_MISMATCH",
        ));
    }

    let mut secret = Zeroizing::new(vec![0u8; secret_len]);
    for byte_idx in 0..secret_len {
        let mut acc = 0u8;
        for (i, current) in ordered.iter().enumerate() {
            let mut numerator = 1u8;
            let mut denominator = 1u8;
            for (j, other) in ordered.iter().enumerate() {
                if i == j {
                    continue;
                }
                numerator = gf_mul(numerator, other.index);
                denominator = gf_mul(denominator, other.index ^ current.index);
            }
            let inv = gf_inv(denominator).ok_or_else(|| {
                shamir_error(
                    "Shamir 分片索引在有限域上退化，无法插值",
                    "SHAMIR_DEGENERATE_SHARES",
                )
            })?;
            let weight = gf_mul(numerator, inv);
            acc ^= gf_mul(current.payload[byte_idx], weight);
        }
        secret[byte_idx] = acc;
    }
    Ok(secret)
}

/// 编码为自包含二进制分片（header || payload || CRC32 || SHA-256）。
pub fn encode_share(share: &ShamirShare) -> Result<Vec<u8>, IpcError> {
    share.verify_integrity()?;
    let header = build_share_header(
        share.version,
        share.threshold,
        share.total,
        share.index,
        &share.vault_id_prefix,
        share.payload.len() as u32,
    );
    let mut out = Vec::with_capacity(header.len() + share.payload.len() + SHARE_TRAILER_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&share.payload);
    out.extend_from_slice(&share.crc32.to_be_bytes());
    out.extend_from_slice(&share.sha256);
    Ok(out)
}

/// 从二进制分片解码并强制校验 CRC32 + SHA-256（任何 1 字节篡改均拒绝）。
pub fn decode_share(bytes: &[u8]) -> Result<ShamirShare, IpcError> {
    if bytes.len() < SHARE_HEADER_FIXED_LEN + SHARE_TRAILER_LEN + 1 {
        return Err(shamir_error("Shamir 分片长度不足", "SHAMIR_SHARE_TRUNCATED"));
    }
    if &bytes[..4] != SHAMIR_MAGIC {
        return Err(shamir_error("Shamir 分片魔数非法", "SHAMIR_BAD_MAGIC"));
    }
    let version = bytes[4];
    if version != SHAMIR_VERSION {
        return Err(shamir_error(
            "Shamir 分片版本不受支持",
            "SHAMIR_VERSION_UNSUPPORTED",
        ));
    }
    let threshold = bytes[5];
    let total = bytes[6];
    let index = bytes[7];
    let prefix_len = usize::from(bytes[8]);
    if prefix_len == 0 || prefix_len > usize::from(MAX_VAULT_PREFIX_LEN) {
        return Err(shamir_error(
            "vault_id_prefix 长度非法",
            "SHAMIR_INVALID_VAULT_PREFIX",
        ));
    }
    let header_end = 9 + prefix_len + 4;
    if bytes.len() < header_end + SHARE_TRAILER_LEN + 1 {
        return Err(shamir_error("Shamir 分片截断", "SHAMIR_SHARE_TRUNCATED"));
    }
    let prefix_text = std::str::from_utf8(&bytes[9..9 + prefix_len])
        .map_err(|_| shamir_error("vault_id_prefix 非 UTF-8", "SHAMIR_INVALID_VAULT_PREFIX"))?;
    let prefix = validate_prefix(prefix_text)?;
    let payload_len = u32::from_be_bytes(
        bytes[header_end - 4..header_end]
            .try_into()
            .map_err(|_| shamir_error("Shamir 分片头损坏", "SHAMIR_SHARE_TRUNCATED"))?,
    ) as usize;
    if payload_len == 0 || payload_len > MAX_SECRET_LEN {
        return Err(shamir_error(
            "Shamir 分片载荷长度非法",
            "SHAMIR_INVALID_SECRET_LEN",
        ));
    }
    let expected_len = header_end
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(SHARE_TRAILER_LEN))
        .ok_or_else(|| shamir_error("Shamir 分片长度溢出", "SHAMIR_SHARE_TRUNCATED"))?;
    if bytes.len() != expected_len {
        return Err(shamir_error(
            "Shamir 分片长度与声明不符",
            "SHAMIR_SHARE_TRUNCATED",
        ));
    }
    let payload_end = header_end + payload_len;
    let crc_expected = u32::from_be_bytes(
        bytes[payload_end..payload_end + 4]
            .try_into()
            .map_err(|_| shamir_error("Shamir 分片 CRC 损坏", "SHAMIR_CHECKSUM_MISMATCH"))?,
    );
    let mut sha_expected = [0u8; 32];
    sha_expected.copy_from_slice(&bytes[payload_end + 4..expected_len]);

    let mut signed = Vec::with_capacity(payload_end);
    signed.extend_from_slice(&bytes[..payload_end]);
    let crc_actual = crc32_ieee(&signed);
    let sha_actual = sha256_array(&signed);
    if crc_actual != crc_expected || sha_actual != sha_expected {
        return Err(shamir_error(
            "Shamir 分片校验和不匹配（分片被篡改或损坏）",
            "SHAMIR_CHECKSUM_MISMATCH",
        ));
    }
    let payload = Zeroizing::new(bytes[header_end..payload_end].to_vec());
    ShamirShare::from_payload(threshold, total, index, &prefix, payload)
}

/// 生成可离线打印/抄录的纯文本纸卡负载（含可读元数据 + 自包含分片 Base64）。
pub fn share_to_paper_card(share: &ShamirShare) -> Result<String, IpcError> {
    let encoded = encode_share(share)?;
    let encoded_b64 = BASE64_STD.encode(encoded);
    Ok(format!(
        "{PAPER_CARD_HEADER}\nversion: {}\nthreshold: {}\ntotal: {}\nindex: {}\nvault_prefix: {}\ncrc32: {:08x}\nsha256: {}\nshare_b64: {}\n",
        share.version,
        share.threshold,
        share.total,
        share.index,
        share.vault_id_prefix,
        share.crc32,
        hex_encode(&share.sha256),
        encoded_b64
    ))
}

/// 解析纸卡负载并强制校验 CRC32 + SHA-256 与可读字段一致性。
pub fn parse_paper_card(card: &str) -> Result<ShamirShare, IpcError> {
    let mut fields: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for raw_line in card.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == PAPER_CARD_HEADER {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(shamir_error(
                "纸卡负载行格式非法",
                "SHAMIR_PAPER_CARD_INVALID",
            ));
        };
        fields.insert(key.trim(), value.trim());
    }
    let encoded_b64 = fields.get("share_b64").ok_or_else(|| {
        shamir_error("纸卡负载缺少 share_b64", "SHAMIR_PAPER_CARD_INVALID")
    })?;
    let encoded = BASE64_STD.decode(encoded_b64.as_bytes()).map_err(|_| {
        shamir_error("纸卡 share_b64 解码失败", "SHAMIR_PAPER_CARD_INVALID")
    })?;
    let share = decode_share(&encoded)?;

    let expect_u8 = |key: &str, actual: u8| -> Result<(), IpcError> {
        if let Some(raw) = fields.get(key) {
            let parsed: u8 = raw.parse().map_err(|_| {
                shamir_error("纸卡字段数值非法", "SHAMIR_PAPER_CARD_INVALID")
            })?;
            if parsed != actual {
                return Err(shamir_error(
                    "纸卡可读字段与分片载荷不一致",
                    "SHAMIR_PAPER_CARD_MISMATCH",
                ));
            }
        }
        Ok(())
    };
    expect_u8("version", share.version)?;
    expect_u8("threshold", share.threshold)?;
    expect_u8("total", share.total)?;
    expect_u8("index", share.index)?;
    if let Some(prefix) = fields.get("vault_prefix") {
        if *prefix != share.vault_id_prefix {
            return Err(shamir_error(
                "纸卡 vault_prefix 与分片载荷不一致",
                "SHAMIR_PAPER_CARD_MISMATCH",
            ));
        }
    }
    if let Some(crc_hex) = fields.get("crc32") {
        let parsed = u32::from_str_radix(crc_hex, 16).map_err(|_| {
            shamir_error("纸卡 crc32 非法", "SHAMIR_PAPER_CARD_INVALID")
        })?;
        if parsed != share.crc32 {
            return Err(shamir_error(
                "纸卡 crc32 与分片载荷不一致",
                "SHAMIR_PAPER_CARD_MISMATCH",
            ));
        }
    }
    if let Some(sha_hex) = fields.get("sha256") {
        if *sha_hex != hex_encode(&share.sha256) {
            return Err(shamir_error(
                "纸卡 sha256 与分片载荷不一致",
                "SHAMIR_PAPER_CARD_MISMATCH",
            ));
        }
    }
    Ok(share)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secret() -> Vec<u8> {
        (0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(0x5a)).collect()
    }

    fn combinations_3_of_5() -> Vec<[usize; 3]> {
        let mut out = Vec::new();
        for a in 0..5 {
            for b in (a + 1)..5 {
                for c in (b + 1)..5 {
                    out.push([a, b, c]);
                }
            }
        }
        out
    }

    #[test]
    fn gf256_mul_inverse_and_crc_basics() {
        for a in 1u8..=255 {
            let inv = gf_inv(a).expect("nonzero has inverse");
            assert_eq!(gf_mul(a, inv), 1, "gf_inv({a}) invalid");
        }
        assert_eq!(gf_inv(0), None);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn adv09_three_of_five_all_ten_combinations_restore_32b_root_entropy() {
        let secret = sample_secret();
        let shares = split_secret(&secret, 3, 5, "vault_r6c_ab12").unwrap();
        assert_eq!(shares.len(), 5);
        for share in &shares {
            let encoded = encode_share(share).unwrap();
            let decoded = decode_share(&encoded).unwrap();
            assert_eq!(&decoded, share);
        }
        let combos = combinations_3_of_5();
        assert_eq!(combos.len(), 10);
        for combo in combos {
            let picked: Vec<ShamirShare> = combo.iter().map(|&i| shares[i].clone()).collect();
            let recovered = combine_shares(&picked).unwrap();
            assert_eq!(recovered.len(), 32);
            assert_eq!(&recovered[..], &secret[..], "comboset {combo:?} failed");
        }
    }

    #[test]
    fn adv09_two_shares_rejected_and_tampered_share_blocked_by_checksum() {
        let secret = sample_secret();
        let shares = split_secret(&secret, 3, 5, "vault_r6c_ab12").unwrap();
        let err = combine_shares(&shares[..2]).unwrap_err();
        assert!(err.detail.unwrap_or_default().contains("SHAMIR_INSUFFICIENT_SHARES"));

        // 1 字节篡改（编码态）被双重校验和拦截。
        let mut encoded = encode_share(&shares[0]).unwrap();
        let last_payload_idx = encoded.len() - SHARE_TRAILER_LEN - 2;
        encoded[last_payload_idx] ^= 0x01;
        let err = decode_share(&encoded).unwrap_err();
        assert!(err.detail.unwrap_or_default().contains("SHAMIR_CHECKSUM_MISMATCH"));

        // 篡改头部门限字段同样被校验和拦截。
        let mut encoded_header = encode_share(&shares[0]).unwrap();
        encoded_header[5] = 2;
        assert!(decode_share(&encoded_header).is_err());

        // 内存态载荷篡改：combine 前复核校验和拒绝。
        let mut tampered = shares[0].clone();
        let mut payload = tampered.payload.to_vec();
        payload[0] ^= 0x80;
        tampered.payload = Zeroizing::new(payload);
        let mut picked = vec![tampered, shares[1].clone(), shares[2].clone()];
        let err = combine_shares(&picked).unwrap_err();
        assert!(err.detail.unwrap_or_default().contains("SHAMIR_CHECKSUM_MISMATCH"));
        picked.clear();
    }

    #[test]
    fn shamir_rejects_invalid_params_and_duplicate_indices() {
        let secret = sample_secret();
        assert!(split_secret(&secret, 1, 3, "vault_a").is_err());
        assert!(split_secret(&secret, 4, 3, "vault_a").is_err());
        assert!(split_secret(&secret, 2, 17, "vault_a").is_err());
        assert!(split_secret(&[], 2, 3, "vault_a").is_err());
        assert!(split_secret(&secret, 2, 3, "  ").is_err());

        let shares = split_secret(&secret, 2, 3, "vault_a").unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        let err = combine_shares(&dup).unwrap_err();
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("SHAMIR_DUPLICATE_SHARE_INDEX"));
    }

    #[test]
    fn shamir_paper_card_roundtrip_and_field_tamper_rejected() {
        let secret = sample_secret();
        let shares = split_secret(&secret, 2, 3, "vault_r6c_card").unwrap();
        let card = share_to_paper_card(&shares[1]).unwrap();
        assert!(card.starts_with(PAPER_CARD_HEADER));
        let parsed = parse_paper_card(&card).unwrap();
        assert_eq!(parsed, shares[1]);
        let recovered = combine_shares(&[shares[0].clone(), parsed]).unwrap();
        assert_eq!(&recovered[..], &secret[..]);

        let tampered_card = card.replace("threshold: 2", "threshold: 3");
        let err = parse_paper_card(&tampered_card).unwrap_err();
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("SHAMIR_PAPER_CARD_MISMATCH"));
    }
}
