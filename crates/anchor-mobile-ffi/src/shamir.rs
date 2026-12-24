//! GF(256) Shamir M-of-N 离线分片与重组（与桌面 `src-tauri/src/core/shamir.rs` 逐字节互通）。
//!
//! * 有限域不可约多项式 `0x11B`（AES），`2 <= M <= N <= 16`，秘密 `1..=4096` 字节；
//! * 二进制分片布局：`AVSH || version || threshold || total || index || prefix_len || prefix
//!   || payload_len(u32 BE) || payload || crc32(u32 BE) || sha256(32B)`；
//! * 纸卡文本格式：`ANCHOR-VAULT SHAMIR SHARE CARD v1` + 固定顺序字段 + `share_b64`；
//! * CRC32 (IEEE 802.3) 与 SHA-256 均覆盖 `header || payload`，任意 1 字节篡改必拒收；
//! * 分片载荷与重组结果全程 `Zeroizing`，离开作用域立即清零。

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::MobileFfiError;

pub const SHAMIR_VERSION_V1: u8 = 1;
pub const SHAMIR_VERSION: u8 = 2;
pub const SHAMIR_MAGIC: &[u8; 4] = b"AVSH";
pub const SHAMIR_SLIP39_HMAC_TAG_LEN: usize = 4;
const SHAMIR_SLIP39_HMAC_DOMAIN: &[u8] = b"av.v1.shamir.slip39.mac";
pub const MIN_THRESHOLD: u8 = 2;
pub const MAX_SHARES: u8 = 16;
pub const MAX_SECRET_LEN: usize = 4096;
pub const MAX_VAULT_PREFIX_LEN: u8 = 64;
pub const PAPER_CARD_HEADER: &str = "ANCHOR-VAULT SHAMIR SHARE CARD v1";
pub const MAX_SHAMIR_JSON_BYTES: usize = 1024 * 1024;

const SHARE_HEADER_FIXED_LEN: usize = 4 + 1 + 1 + 1 + 1 + 1 + 4;
const SHARE_TRAILER_LEN: usize = 4 + 32;

/// 单份 Shamir 分片（含自描述元数据与双重校验和）。
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("version", &self.version)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("index", &self.index)
            .field("vault_id_prefix", &self.vault_id_prefix)
            .field("payload", &"<redacted>")
            .field("crc32", &self.crc32)
            .field("sha256", &"<redacted>")
            .finish()
    }
}

/// 与桌面 `ShamirShareDto` 字段逐字一致的 JSON 分片对象（零化字符串载荷）。
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct ShamirShareDto {
    pub version: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub share_index: u8,
    pub vault_id_prefix: String,
    pub share_b64: String,
    pub paper_card: String,
    pub sha256_hex: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct ShamirSplitResponse {
    pub version: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub vault_id_prefix: String,
    pub shares: Vec<ShamirShareDto>,
}

fn format_err(message: impl Into<String>) -> MobileFfiError {
    MobileFfiError::FormatError(message.into())
}

fn invalid_err(message: impl Into<String>) -> MobileFfiError {
    MobileFfiError::InvalidArgument(message.into())
}

fn checksum_err() -> MobileFfiError {
    MobileFfiError::AuthOrDecryptFailed(
        "Shamir 分片校验和不匹配（SHAMIR_CHECKSUM_MISMATCH，分片被篡改或损坏）".to_string(),
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 有限域 GF(2^8) 乘法（不可约多项式 0x11B · 无分支位元掩码恒定时间实现，DB-26）。
#[inline]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        product ^= a & lsb_mask;
        let hi_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & hi_mask);
        b >>= 1;
    }
    product
}

/// 有限域 GF(2^8) 求逆（`a^254` · 固定迭代链无秘密相关分支，DB-26）；0 无逆元。
#[inline]
pub fn gf_inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    let mut result = 1u8;
    let mut base = a;
    for bit in 0..8 {
        if bit > 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
    }
    Some(result)
}

fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = sha256_array(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    for &b in key_block.iter() {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_array(&ipad);

    let mut opad = Zeroizing::new(Vec::with_capacity(64 + 32));
    for &b in key_block.iter() {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    sha256_array(&opad)
}

fn compute_slip39_hmac_tag(
    secret: &[u8],
    threshold: u8,
    total: u8,
    vault_prefix: &str,
) -> [u8; SHAMIR_SLIP39_HMAC_TAG_LEN] {
    let mut msg = Vec::with_capacity(
        SHAMIR_SLIP39_HMAC_DOMAIN.len() + 3 + vault_prefix.len() + 4,
    );
    msg.extend_from_slice(SHAMIR_SLIP39_HMAC_DOMAIN);
    msg.push(threshold);
    msg.push(total);
    msg.push(vault_prefix.len() as u8);
    msg.extend_from_slice(vault_prefix.as_bytes());
    msg.extend_from_slice(&(secret.len() as u32).to_be_bytes());
    let mac = hmac_sha256_raw(secret, &msg);
    let mut tag = [0u8; SHAMIR_SLIP39_HMAC_TAG_LEN];
    tag.copy_from_slice(&mac[..SHAMIR_SLIP39_HMAC_TAG_LEN]);
    tag
}

#[inline]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// IEEE 802.3 CRC-32（与桌面 `core/shamir.rs::crc32_ieee` 完全一致）。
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
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn validate_threshold_params(threshold: u8, total: u8) -> Result<(), MobileFfiError> {
    if !(MIN_THRESHOLD..=MAX_SHARES).contains(&threshold) || total < threshold || total > MAX_SHARES
    {
        return Err(invalid_err(
            "Shamir 门限参数非法（SHAMIR_INVALID_THRESHOLD，要求 2 <= M <= N <= 16）",
        ));
    }
    Ok(())
}

fn validate_prefix(prefix: &str) -> Result<String, MobileFfiError> {
    let trimmed = prefix.trim();
    if trimmed.is_empty()
        || trimmed.len() > usize::from(MAX_VAULT_PREFIX_LEN)
        || !trimmed.is_ascii()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(invalid_err(
            "vault_id_prefix 非法（SHAMIR_INVALID_VAULT_PREFIX，需 1..=64 位 ASCII 标识字符）",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_secret(secret: &[u8]) -> Result<(), MobileFfiError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(invalid_err(format!(
            "Shamir 秘密长度非法（SHAMIR_INVALID_SECRET_LEN，需 1..={MAX_SECRET_LEN} 字节）"
        )));
    }
    Ok(())
}

fn validate_payload_for_version(payload: &[u8], version: u8) -> Result<(), MobileFfiError> {
    let (min_len, max_len) = match version {
        SHAMIR_VERSION_V1 => (1usize, MAX_SECRET_LEN),
        SHAMIR_VERSION => (
            SHAMIR_SLIP39_HMAC_TAG_LEN + 1,
            MAX_SECRET_LEN + SHAMIR_SLIP39_HMAC_TAG_LEN,
        ),
        _ => {
            return Err(format_err(
                "Shamir 分片版本不受支持（SHAMIR_VERSION_UNSUPPORTED）",
            ))
        }
    };
    if payload.len() < min_len || payload.len() > max_len {
        return Err(invalid_err(format!(
            "Shamir 分片载荷长度非法（SHAMIR_INVALID_SECRET_LEN，需 {min_len}..={max_len} 字节）"
        )));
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
    ) -> Result<Self, MobileFfiError> {
        validate_threshold_params(threshold, total)?;
        let prefix = validate_prefix(vault_prefix)?;
        validate_payload_for_version(&payload, SHAMIR_VERSION)?;
        if index == 0 || index > total {
            return Err(invalid_err(
                "share_index 越界（SHAMIR_INVALID_SHARE_INDEX，需 1..=N）",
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

    /// 复核分片元数据与 CRC32/SHA-256 校验和（防止内存载荷被篡改；兼容 v1 与 v2/SLIP-0039）。
    pub fn verify_integrity(&self) -> Result<(), MobileFfiError> {
        if self.version != SHAMIR_VERSION && self.version != SHAMIR_VERSION_V1 {
            return Err(format_err(
                "Shamir 分片版本不受支持（SHAMIR_VERSION_UNSUPPORTED）",
            ));
        }
        validate_threshold_params(self.threshold, self.total)?;
        let prefix = validate_prefix(&self.vault_id_prefix)?;
        validate_payload_for_version(&self.payload, self.version)?;
        if self.index == 0 || self.index > self.total {
            return Err(invalid_err(
                "share_index 越界（SHAMIR_INVALID_SHARE_INDEX，需 1..=N）",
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
        if crc32 != self.crc32 || !ct_eq_bytes(&sha256, &self.sha256) {
            return Err(checksum_err());
        }
        Ok(())
    }
}

/// 将秘密按 `threshold`-of-`total` 切分为 N 份自描述分片（2 <= M <= N <= 16）。
///
/// DB-26：与桌面端 `core/shamir.rs` 逐字节互通，v2 载荷嵌入 SLIP-0039 4B HMAC 完整性标签。
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
    vault_id_prefix: &str,
) -> Result<Vec<ShamirShare>, MobileFfiError> {
    validate_threshold_params(threshold, total)?;
    validate_secret(secret)?;
    let prefix = validate_prefix(vault_id_prefix)?;

    let slip39_tag = compute_slip39_hmac_tag(secret, threshold, total, &prefix);
    let mut framed_secret = Zeroizing::new(Vec::with_capacity(
        SHAMIR_SLIP39_HMAC_TAG_LEN + secret.len(),
    ));
    framed_secret.extend_from_slice(&slip39_tag);
    framed_secret.extend_from_slice(secret);

    let coeffs_per_byte = usize::from(threshold - 1);
    let pool_len = framed_secret.len() * coeffs_per_byte;
    let mut coefficient_pool = Zeroizing::new(vec![0u8; pool_len]);
    let mut filled = 0usize;
    while filled < pool_len {
        let mut chunk = [0u8; 32];
        getrandom::getrandom(&mut chunk)
            .map_err(|err| MobileFfiError::AuthOrDecryptFailed(format!("安全随机数不可用: {err}")))?;
        let take = (pool_len - filled).min(chunk.len());
        coefficient_pool[filled..filled + take].copy_from_slice(&chunk[..take]);
        filled += take;
    }

    let mut shares = Vec::with_capacity(usize::from(total));
    for index in 1..=total {
        let mut payload = Zeroizing::new(vec![0u8; framed_secret.len()]);
        for (byte_idx, &secret_byte) in framed_secret.iter().enumerate() {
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
            threshold, total, index, &prefix, payload,
        )?);
    }
    Ok(shares)
}

/// 使用至少 `threshold` 份分片经 Lagrange 插值（x=0）重组秘密。
pub fn combine_shares(shares: &[ShamirShare]) -> Result<Zeroizing<Vec<u8>>, MobileFfiError> {
    let first = shares.first().ok_or_else(|| {
        invalid_err("未提供任何 Shamir 分片（SHAMIR_INSUFFICIENT_SHARES）")
    })?;
    validate_threshold_params(first.threshold, first.total)?;
    for share in shares {
        share.verify_integrity()?;
        if share.version != first.version
            || share.threshold != first.threshold
            || share.total != first.total
            || share.vault_id_prefix != first.vault_id_prefix
        {
            return Err(invalid_err(
                "Shamir 分片元数据不一致（SHAMIR_SHARE_METADATA_MISMATCH）",
            ));
        }
    }
    if shares.len() < usize::from(first.threshold) {
        return Err(invalid_err(format!(
            "Shamir 分片数量不足（SHAMIR_INSUFFICIENT_SHARES）：需要 {} 份，实际 {} 份",
            first.threshold,
            shares.len()
        )));
    }

    let mut ordered: Vec<&ShamirShare> = shares.iter().collect();
    ordered.sort_by_key(|share| share.index);
    for pair in ordered.windows(2) {
        if pair[0].index == pair[1].index {
            return Err(invalid_err(
                "Shamir 分片索引重复（SHAMIR_DUPLICATE_SHARE_INDEX）",
            ));
        }
    }

    let secret_len = first.payload.len();
    if ordered.iter().any(|share| share.payload.len() != secret_len) {
        return Err(invalid_err(
            "Shamir 分片载荷长度不一致（SHAMIR_PAYLOAD_LEN_MISMATCH）",
        ));
    }

    let mut recovered = Zeroizing::new(vec![0u8; secret_len]);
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
                invalid_err("Shamir 分片索引在有限域上退化，无法插值（SHAMIR_DEGENERATE_SHARES）")
            })?;
            let weight = gf_mul(numerator, inv);
            acc ^= gf_mul(current.payload[byte_idx], weight);
        }
        recovered[byte_idx] = acc;
    }

    if first.version == SHAMIR_VERSION {
        if recovered.len() <= SHAMIR_SLIP39_HMAC_TAG_LEN {
            return Err(invalid_err(
                "Shamir v2 重组载荷长度不足（SHAMIR_SHARE_INTEGRITY_FAILED）",
            ));
        }
        let (tag_bytes, secret_bytes) = recovered.split_at(SHAMIR_SLIP39_HMAC_TAG_LEN);
        let expected_tag = compute_slip39_hmac_tag(
            secret_bytes,
            first.threshold,
            first.total,
            &first.vault_id_prefix,
        );
        if !ct_eq_bytes(tag_bytes, &expected_tag) {
            return Err(invalid_err(
                "Shamir 重组 SLIP-0039 4B HMAC 完整性校验失败（SHAMIR_SHARE_INTEGRITY_FAILED）",
            ));
        }
        return Ok(Zeroizing::new(secret_bytes.to_vec()));
    }

    Ok(recovered)
}

/// 编码为自包含二进制分片（header || payload || CRC32 || SHA-256）。
pub fn encode_share(share: &ShamirShare) -> Result<Vec<u8>, MobileFfiError> {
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
pub fn decode_share(bytes: &[u8]) -> Result<ShamirShare, MobileFfiError> {
    if bytes.len() < SHARE_HEADER_FIXED_LEN + SHARE_TRAILER_LEN + 1 {
        return Err(format_err(
            "Shamir 分片长度不足（SHAMIR_SHARE_TRUNCATED）",
        ));
    }
    if &bytes[..4] != SHAMIR_MAGIC {
        return Err(format_err("Shamir 分片魔数非法（SHAMIR_BAD_MAGIC）"));
    }
    let version = bytes[4];
    if version != SHAMIR_VERSION && version != SHAMIR_VERSION_V1 {
        return Err(format_err(
            "Shamir 分片版本不受支持（SHAMIR_VERSION_UNSUPPORTED）",
        ));
    }
    let threshold = bytes[5];
    let total = bytes[6];
    let index = bytes[7];
    let prefix_len = usize::from(bytes[8]);
    if prefix_len == 0 || prefix_len > usize::from(MAX_VAULT_PREFIX_LEN) {
        return Err(invalid_err(
            "vault_id_prefix 长度非法（SHAMIR_INVALID_VAULT_PREFIX）",
        ));
    }
    let header_end = 9 + prefix_len + 4;
    if bytes.len() < header_end + SHARE_TRAILER_LEN + 1 {
        return Err(format_err("Shamir 分片截断（SHAMIR_SHARE_TRUNCATED）"));
    }
    let prefix_text = std::str::from_utf8(&bytes[9..9 + prefix_len]).map_err(|_| {
        invalid_err("vault_id_prefix 非 UTF-8（SHAMIR_INVALID_VAULT_PREFIX）")
    })?;
    let prefix = validate_prefix(prefix_text)?;
    let payload_len = u32::from_be_bytes(
        bytes[header_end - 4..header_end]
            .try_into()
            .map_err(|_| format_err("Shamir 分片头损坏（SHAMIR_SHARE_TRUNCATED）"))?,
    ) as usize;
    if payload_len == 0 || payload_len > MAX_SECRET_LEN + SHAMIR_SLIP39_HMAC_TAG_LEN {
        return Err(invalid_err(
            "Shamir 分片载荷长度非法（SHAMIR_INVALID_SECRET_LEN）",
        ));
    }
    let expected_len = header_end
        .checked_add(payload_len)
        .and_then(|value| value.checked_add(SHARE_TRAILER_LEN))
        .ok_or_else(|| format_err("Shamir 分片长度溢出（SHAMIR_SHARE_TRUNCATED）"))?;
    if bytes.len() != expected_len {
        return Err(format_err(
            "Shamir 分片长度与声明不符（SHAMIR_SHARE_TRUNCATED）",
        ));
    }
    let payload_end = header_end + payload_len;
    let crc_expected = u32::from_be_bytes(
        bytes[payload_end..payload_end + 4]
            .try_into()
            .map_err(|_| checksum_err())?,
    );
    let mut sha_expected = [0u8; 32];
    sha_expected.copy_from_slice(&bytes[payload_end + 4..expected_len]);

    let mut signed = Vec::with_capacity(payload_end);
    signed.extend_from_slice(&bytes[..payload_end]);
    let crc_actual = crc32_ieee(&signed);
    let sha_actual = sha256_array(&signed);
    if crc_actual != crc_expected || sha_actual != sha_expected {
        return Err(checksum_err());
    }
    let payload = Zeroizing::new(bytes[header_end..payload_end].to_vec());
    validate_threshold_params(threshold, total)?;
    validate_payload_for_version(&payload, version)?;
    if index == 0 || index > total {
        return Err(invalid_err(
            "share_index 越界（SHAMIR_INVALID_SHARE_INDEX，需 1..=N）",
        ));
    }
    Ok(ShamirShare {
        version,
        threshold,
        total,
        index,
        vault_id_prefix: prefix,
        payload,
        crc32: crc_actual,
        sha256: sha_actual,
    })
}

/// 生成可离线打印/抄录的纯文本纸卡负载（与桌面 `share_to_paper_card` 格式逐字节一致）。
pub fn share_to_paper_card(share: &ShamirShare) -> Result<String, MobileFfiError> {
    let encoded = Zeroizing::new(encode_share(share)?);
    let encoded_b64 = BASE64_STD.encode(&encoded[..]);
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
pub fn parse_paper_card(card: &str) -> Result<ShamirShare, MobileFfiError> {
    let mut fields: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for raw_line in card.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == PAPER_CARD_HEADER {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format_err(
                "纸卡负载行格式非法（SHAMIR_PAPER_CARD_INVALID）",
            ));
        };
        fields.insert(key.trim(), value.trim());
    }
    let encoded_b64 = fields
        .get("share_b64")
        .ok_or_else(|| format_err("纸卡负载缺少 share_b64（SHAMIR_PAPER_CARD_INVALID）"))?;
    let encoded = BASE64_STD
        .decode(encoded_b64.as_bytes())
        .map_err(|_| format_err("纸卡 share_b64 解码失败（SHAMIR_PAPER_CARD_INVALID）"))?;
    let share = decode_share(&encoded)?;

    let expect_u8 = |key: &str, actual: u8| -> Result<(), MobileFfiError> {
        if let Some(raw) = fields.get(key) {
            let parsed: u8 = raw.parse().map_err(|_| {
                format_err("纸卡字段数值非法（SHAMIR_PAPER_CARD_INVALID）")
            })?;
            if parsed != actual {
                return Err(MobileFfiError::AuthOrDecryptFailed(
                    "纸卡可读字段与分片载荷不一致（SHAMIR_PAPER_CARD_MISMATCH）".to_string(),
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
            return Err(MobileFfiError::AuthOrDecryptFailed(
                "纸卡 vault_prefix 与分片载荷不一致（SHAMIR_PAPER_CARD_MISMATCH）".to_string(),
            ));
        }
    }
    if let Some(crc_hex) = fields.get("crc32") {
        let parsed = u32::from_str_radix(crc_hex, 16)
            .map_err(|_| format_err("纸卡 crc32 非法（SHAMIR_PAPER_CARD_INVALID）"))?;
        if parsed != share.crc32 {
            return Err(MobileFfiError::AuthOrDecryptFailed(
                "纸卡 crc32 与分片载荷不一致（SHAMIR_PAPER_CARD_MISMATCH）".to_string(),
            ));
        }
    }
    if let Some(sha_hex) = fields.get("sha256") {
        if *sha_hex != hex_encode(&share.sha256) {
            return Err(MobileFfiError::AuthOrDecryptFailed(
                "纸卡 sha256 与分片载荷不一致（SHAMIR_PAPER_CARD_MISMATCH）".to_string(),
            ));
        }
    }
    Ok(share)
}

/// 切分秘密并序列化为与桌面 `ShamirShareDto` 对齐的 JSON 字节。
pub fn split_secret_json(
    secret: &[u8],
    threshold: u8,
    total: u8,
    vault_id_prefix: &str,
) -> Result<Vec<u8>, MobileFfiError> {
    let shares = split_secret(secret, threshold, total, vault_id_prefix)?;
    let mut items = Vec::with_capacity(shares.len());
    for share in &shares {
        let encoded = Zeroizing::new(encode_share(share)?);
        let share_b64 = BASE64_STD.encode(&encoded[..]);
        let paper_card = share_to_paper_card(share)?;
        items.push(ShamirShareDto {
            version: share.version,
            threshold: share.threshold,
            total_shares: share.total,
            share_index: share.index,
            vault_id_prefix: share.vault_id_prefix.clone(),
            share_b64,
            paper_card,
            sha256_hex: hex_encode(&share.sha256),
        });
    }
    let prefix = shares
        .first()
        .map(|share| share.vault_id_prefix.clone())
        .unwrap_or_default();
    let response = ShamirSplitResponse {
        version: SHAMIR_VERSION,
        threshold,
        total_shares: total,
        vault_id_prefix: prefix,
        shares: items,
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|err| format_err(format!("Shamir 分片 JSON 序列化失败: {err}")))?;
    if bytes.len() > MAX_SHAMIR_JSON_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "Shamir 分片 JSON 体积超限: {} > {MAX_SHAMIR_JSON_BYTES} bytes",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn decode_share_b64(text: &str) -> Result<ShamirShare, MobileFfiError> {
    let bytes = BASE64_STD
        .decode(text.trim().as_bytes())
        .map_err(|_| format_err("Shamir share_b64 解码失败（SHAMIR_PAPER_CARD_INVALID）"))?;
    decode_share(&bytes)
}

fn share_from_text(text: &str) -> Result<ShamirShare, MobileFfiError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format_err("Shamir 分片文本为空"));
    }
    if trimmed.starts_with(PAPER_CARD_HEADER) || trimmed.contains('\n') {
        parse_paper_card(trimmed)
    } else {
        decode_share_b64(trimmed)
    }
}

fn share_from_json_value(value: &Value) -> Result<ShamirShare, MobileFfiError> {
    match value {
        Value::String(text) => share_from_text(text),
        Value::Object(map) => {
            let paper = map.get("paper_card").and_then(Value::as_str);
            let b64 = map.get("share_b64").and_then(Value::as_str);
            match (paper, b64) {
                (Some(card), Some(encoded)) => {
                    let from_card = parse_paper_card(card)?;
                    let from_b64 = decode_share_b64(encoded)?;
                    if from_card != from_b64 {
                        return Err(MobileFfiError::AuthOrDecryptFailed(
                            "Shamir 分片 paper_card 与 share_b64 不一致（SHAMIR_PAPER_CARD_MISMATCH）"
                                .to_string(),
                        ));
                    }
                    Ok(from_card)
                }
                (Some(card), None) => parse_paper_card(card),
                (None, Some(encoded)) => decode_share_b64(encoded),
                (None, None) => Err(format_err(
                    "Shamir 分片对象缺少 paper_card / share_b64",
                )),
            }
        }
        _ => Err(format_err("Shamir 分片元素必须为字符串或对象")),
    }
}

/// 解析多种桌面/移动端兼容形态的分片 JSON 并重组秘密：
/// * `[...]`：分片对象或纸卡/base64 字符串数组；
/// * `{"shares":[...]}`：`av_shamir_split_json` 输出；
/// * `{"shares_b64":[...]}`：桌面 `ShamirRecoverRequest` 形态。
pub fn recover_secret_json(json_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, MobileFfiError> {
    if json_bytes.len() > MAX_SHAMIR_JSON_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "Shamir 分片 JSON 体积超限: {} > {MAX_SHAMIR_JSON_BYTES} bytes",
            json_bytes.len()
        )));
    }
    let value: Value = serde_json::from_slice(json_bytes)
        .map_err(|err| format_err(format!("Shamir 分片 JSON 解析失败: {err}")))?;
    let items: Vec<&Value> = match &value {
        Value::Array(array) => array.iter().collect(),
        Value::Object(map) => {
            if let Some(Value::Array(array)) = map.get("shares") {
                array.iter().collect()
            } else if let Some(Value::Array(array)) = map.get("shares_b64") {
                array.iter().collect()
            } else if map.contains_key("share_b64") || map.contains_key("paper_card") {
                vec![&value]
            } else {
                return Err(format_err("Shamir 分片 JSON 缺少 shares / shares_b64"));
            }
        }
        _ => return Err(format_err("Shamir 分片 JSON 必须为数组或对象")),
    };
    let mut shares = Vec::with_capacity(items.len());
    for item in items {
        shares.push(share_from_json_value(item)?);
    }
    combine_shares(&shares)
}
