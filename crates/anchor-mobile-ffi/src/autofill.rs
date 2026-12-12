//! 移动端 `< 10 MiB` 零 Argon2id AutoFill 加密增量索引单真源编解码器与域名安全边界匹配层。
//!
//! 二进制帧布局：
//! `[magic: 4B "AVAF"][version: u8 = 1][flags: u32 LE][vault_id_len: u16 LE][vault_id: UTF-8]`
//! `[generation: u64 LE][nonce: 24B XNonce][XChaCha20-Poly1305 ciphertext || 16B tag]`
//!
//! AAD 强绑定 `magic || version || flags || vault_id_len || vault_id || generation`，
//! 解密全程**零 Argon2id 调用**。

use std::io::Read;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::MobileFfiError;

pub const AUTOFILL_INDEX_MAGIC: &[u8; 4] = b"AVAF";
pub const AUTOFILL_INDEX_VERSION: u8 = 1;
pub const AUTOFILL_FLAG_ZSTD: u32 = 1 << 0;
pub const MAX_AUTOFILL_INDEX_BYTES: usize = 10 * 1024 * 1024;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// 解压后明文 JSON 硬上限，防恶意压缩炸弹导致移动端扩展 OOM。
const MAX_DECOMPRESSED_JSON_BYTES: u64 = (MAX_AUTOFILL_INDEX_BYTES as u64) * 4;

/// 常见双段公共后缀列表：禁止单独作为有效域名匹配锚点，防异常条目跨站误命中所有 `*.co.uk` / `*.com.cn`。
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw", "net.tw",
    "com.sg", "com.my", "co.kr", "co.nz", "com.br", "co.in",
];

/// 单条移动端自动填充凭据（零恢复码/PIN/CVV/邮件正文；Debug 全脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AutofillEntry {
    pub entity_id: String,
    pub domain: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub updated_at: i64,
}

impl std::fmt::Debug for AutofillEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutofillEntry")
            .field("entity_id", &self.entity_id)
            .field("domain", &self.domain)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// 移动端 AutoFill 加密增量索引明文负载（离开作用域自动清零）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AutofillIndexPayload {
    pub vault_id: String,
    pub generation: u64,
    pub exported_at_ms: i64,
    #[serde(default)]
    pub entries: Vec<AutofillEntry>,
}

impl std::fmt::Debug for AutofillIndexPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutofillIndexPayload")
            .field("vault_id", &self.vault_id)
            .field("generation", &self.generation)
            .field("exported_at_ms", &self.exported_at_ms)
            .field("entry_count", &self.entries.len())
            .field("entries", &self.entries)
            .finish()
    }
}

fn build_header(vault_id: &str, generation: u64, flags: u32) -> Result<Vec<u8>, MobileFfiError> {
    let vault_id_bytes = vault_id.as_bytes();
    if vault_id_bytes.is_empty() || vault_id_bytes.len() > u16::MAX as usize {
        return Err(MobileFfiError::InvalidArgument(
            "autofill_index vault_id 长度非法".to_string(),
        ));
    }
    let mut header = Vec::with_capacity(4 + 1 + 4 + 2 + vault_id_bytes.len() + 8);
    header.extend_from_slice(AUTOFILL_INDEX_MAGIC);
    header.push(AUTOFILL_INDEX_VERSION);
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(vault_id_bytes.len() as u16).to_le_bytes());
    header.extend_from_slice(vault_id_bytes);
    header.extend_from_slice(&generation.to_le_bytes());
    Ok(header)
}

/// 编码并加密 `autofill_index.enc`（zstd 压缩 + XChaCha20-Poly1305 + 头部 AAD）。
/// 总输出严格 `<= 10 MiB`（`MAX_AUTOFILL_INDEX_BYTES`），超限直接拒绝。
pub fn encode_autofill_index(
    payload: &AutofillIndexPayload,
    key: &[u8; 32],
) -> Result<Vec<u8>, MobileFfiError> {
    let header = build_header(&payload.vault_id, payload.generation, AUTOFILL_FLAG_ZSTD)?;
    let raw_json = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| MobileFfiError::FormatError(format!("autofill_index JSON 序列化失败: {e}")))?,
    );
    let compressed = Zeroizing::new(
        zstd::bulk::compress(&raw_json, 3)
            .map_err(|e| MobileFfiError::FormatError(format!("autofill_index zstd 压缩失败: {e}")))?,
    );

    let total_len = header
        .len()
        .saturating_add(NONCE_LEN)
        .saturating_add(compressed.len())
        .saturating_add(TAG_LEN);
    if total_len > MAX_AUTOFILL_INDEX_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "autofill_index.enc 封装体积超限: {total_len} bytes > {MAX_AUTOFILL_INDEX_BYTES} bytes (10 MiB)"
        )));
    }

    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| MobileFfiError::AuthOrDecryptFailed(format!("随机 XNonce 生成失败: {e}")))?;
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("XChaCha20-Poly1305 初始化失败".to_string()))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: compressed.as_slice(),
                aad: header.as_slice(),
            },
        )
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("autofill_index AEAD 加密失败".to_string()))?;

    let mut out = Vec::with_capacity(header.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    if out.len() > MAX_AUTOFILL_INDEX_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(
            "autofill_index.enc 实际输出超过 10 MiB 硬上限".to_string(),
        ));
    }
    Ok(out)
}

/// 零 Argon2id 直接校验并解密 `autofill_index.enc`。
/// 任何体积越界、魔数/版本异常、密文翻 bit、错密钥或错 `vault_id` AAD 均统一拒绝。
pub fn decode_autofill_index(
    blob: &[u8],
    expected_vault_id: &str,
    key: &[u8; 32],
) -> Result<AutofillIndexPayload, MobileFfiError> {
    if blob.len() > MAX_AUTOFILL_INDEX_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "autofill_index.enc 体积超过 10 MiB 硬上限: {} bytes",
            blob.len()
        )));
    }
    if blob.len() < 4 + 1 + 4 + 2 + 1 + 8 + NONCE_LEN + TAG_LEN {
        return Err(MobileFfiError::FormatError(
            "autofill_index.enc 长度不足".to_string(),
        ));
    }
    if &blob[..4] != AUTOFILL_INDEX_MAGIC {
        return Err(MobileFfiError::FormatError(
            "autofill_index.enc 魔数不匹配".to_string(),
        ));
    }
    if blob[4] != AUTOFILL_INDEX_VERSION {
        return Err(MobileFfiError::FormatError(format!(
            "不支持的 autofill_index.enc 版本: {}",
            blob[4]
        )));
    }
    let flags = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]);
    if (flags & !AUTOFILL_FLAG_ZSTD) != 0 {
        return Err(MobileFfiError::FormatError(format!(
            "未知的 autofill_index.enc 标志位: {flags:#x}"
        )));
    }
    let vault_id_len = u16::from_le_bytes([blob[9], blob[10]]) as usize;
    let header_len = 11usize.saturating_add(vault_id_len).saturating_add(8);
    if vault_id_len == 0 || blob.len() < header_len + NONCE_LEN + TAG_LEN {
        return Err(MobileFfiError::FormatError(
            "autofill_index.enc 头部截断".to_string(),
        ));
    }
    let vault_id_str = std::str::from_utf8(&blob[11..11 + vault_id_len])
        .map_err(|_| MobileFfiError::FormatError("autofill_index.enc vault_id 非法 UTF-8".to_string()))?;
    if vault_id_str != expected_vault_id {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "autofill_index.enc vault_id 与目标金库不匹配".to_string(),
        ));
    }
    let gen_offset = 11 + vault_id_len;
    let header_generation = u64::from_le_bytes(
        blob[gen_offset..gen_offset + 8]
            .try_into()
            .map_err(|_| MobileFfiError::FormatError("autofill_index.enc generation 截断".to_string()))?,
    );

    let header = &blob[..header_len];
    let nonce_bytes = &blob[header_len..header_len + NONCE_LEN];
    let ciphertext = &blob[header_len + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| MobileFfiError::AuthOrDecryptFailed("autofill_index 解密密钥非法".to_string()))?;
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| {
                MobileFfiError::AuthOrDecryptFailed(
                    "autofill_index.enc 验签解密失败（密钥错误或数据已篡改）".to_string(),
                )
            })?,
    );

    let json_bytes = if (flags & AUTOFILL_FLAG_ZSTD) != 0 {
        let decoder = zstd::stream::read::Decoder::new(decrypted.as_slice())
            .map_err(|e| MobileFfiError::FormatError(format!("zstd 解压器初始化失败: {e}")))?;
        let mut limited = decoder.take(MAX_DECOMPRESSED_JSON_BYTES + 1);
        let mut out = Zeroizing::new(Vec::new());
        limited
            .read_to_end(&mut out)
            .map_err(|e| MobileFfiError::FormatError(format!("autofill_index 解压失败: {e}")))?;
        if out.len() as u64 > MAX_DECOMPRESSED_JSON_BYTES {
            return Err(MobileFfiError::SizeLimitExceeded(
                "autofill_index 解压后体积超过安全上限".to_string(),
            ));
        }
        out
    } else {
        decrypted
    };

    let payload: AutofillIndexPayload = serde_json::from_slice(&json_bytes)
        .map_err(|e| MobileFfiError::FormatError(format!("autofill_index JSON 解析失败: {e}")))?;
    if payload.vault_id != expected_vault_id || payload.generation != header_generation {
        return Err(MobileFfiError::AuthOrDecryptFailed(
            "autofill_index 头部元数据与密文负载不一致".to_string(),
        ));
    }
    Ok(payload)
}

/// 判断主机名是否仅为公共后缀（如 `co.uk`、`com.cn`），若是则不得作为匹配锚点。
pub fn is_public_suffix(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if !lower.contains('.') {
        return true;
    }
    MULTI_PART_PUBLIC_SUFFIXES.contains(&lower.as_str())
}

/// 规范化域名或 URL：小写化、剥离 scheme/凭据/端口/路径/query/fragment，拒绝 IP 与非法主机名。
pub fn normalize_autofill_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        &trimmed[idx + 3..]
    } else if trimmed.contains(':') && !trimmed.contains('/') {
        let prefix = trimmed.split(':').next().unwrap_or("");
        let rest = trimmed.split(':').nth(1).unwrap_or("");
        if prefix.is_empty() || rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        trimmed
    } else {
        trimmed
    };

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(host)
}

/// 严格按标签边界与双段公共后缀安全边界判断域名是否匹配：
/// * 公共后缀本身（如 `co.uk`、`com.cn`）绝不作为匹配锚点；
/// * 精确一致：`github.com` == `github.com`；
/// * 注册子域边界：`app.github.com` 命中 `github.com`（`.` 边界，严禁 `evilgithub.com` 误命中 `github.com`）。
fn host_matches_boundary(entry_host: &str, query_host: &str) -> bool {
    if is_public_suffix(entry_host) || is_public_suffix(query_host) {
        return false;
    }
    if entry_host == query_host {
        return true;
    }
    if query_host.len() > entry_host.len()
        && query_host.ends_with(entry_host)
        && query_host.as_bytes()[query_host.len() - entry_host.len() - 1] == b'.'
    {
        return true;
    }
    if entry_host.len() > query_host.len()
        && entry_host.ends_with(query_host)
        && entry_host.as_bytes()[entry_host.len() - query_host.len() - 1] == b'.'
    {
        return true;
    }
    false
}

/// 在已解密的索引负载中按域名检索匹配凭据（精确匹配优先于子域匹配）。
pub fn match_domain<'a>(
    payload: &'a AutofillIndexPayload,
    query_domain: &str,
) -> Vec<&'a AutofillEntry> {
    let Some(query_host) = normalize_autofill_domain(query_domain) else {
        return Vec::new();
    };
    if is_public_suffix(&query_host) {
        return Vec::new();
    }
    let mut exact = Vec::new();
    let mut subdomain = Vec::new();
    for entry in &payload.entries {
        let Some(entry_host) = normalize_autofill_domain(&entry.domain) else {
            continue;
        };
        if is_public_suffix(&entry_host) {
            continue;
        }
        if entry_host == query_host {
            exact.push(entry);
        } else if host_matches_boundary(&entry_host, &query_host) {
            subdomain.push(entry);
        }
    }
    exact.extend(subdomain);
    exact
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> AutofillIndexPayload {
        AutofillIndexPayload {
            vault_id: "vault-ssot-test-01".to_string(),
            generation: 7,
            exported_at_ms: 1_700_000_000_000,
            entries: vec![
                AutofillEntry {
                    entity_id: "e-gh".to_string(),
                    domain: "github.com".to_string(),
                    title: "GitHub".to_string(),
                    username: Some("alice".to_string()),
                    password: "secret-gh-password".to_string(),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                    updated_at: 1_700_000_000_001,
                },
                AutofillEntry {
                    entity_id: "e-uk".to_string(),
                    domain: "co.uk".to_string(),
                    title: "MalformedPublicSuffix".to_string(),
                    username: Some("bad".to_string()),
                    password: "must-never-match".to_string(),
                    totp_secret: None,
                    updated_at: 1_700_000_000_002,
                },
                AutofillEntry {
                    entity_id: "e-bbc".to_string(),
                    domain: "bbc.co.uk".to_string(),
                    title: "BBC".to_string(),
                    username: Some("reader".to_string()),
                    password: "bbc-password".to_string(),
                    totp_secret: None,
                    updated_at: 1_700_000_000_003,
                },
                AutofillEntry {
                    entity_id: "e-cn".to_string(),
                    domain: "com.cn".to_string(),
                    title: "MalformedCnSuffix".to_string(),
                    username: None,
                    password: "must-never-match-cn".to_string(),
                    totp_secret: None,
                    updated_at: 1_700_000_000_004,
                },
            ],
        }
    }

    #[test]
    fn roundtrip_encode_decode_and_redacted_debug() {
        let key = [0x4Au8; 32];
        let payload = sample_payload();
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("secret-gh-password"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));

        let blob = encode_autofill_index(&payload, &key).expect("encode");
        assert!(blob.len() <= MAX_AUTOFILL_INDEX_BYTES);

        let decoded = decode_autofill_index(&blob, &payload.vault_id, &key).expect("decode");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn rejects_tamper_wrong_key_wrong_vault_id_and_oversized_blob() {
        let key = [0x55u8; 32];
        let wrong_key = [0x66u8; 32];
        let payload = sample_payload();
        let mut blob = encode_autofill_index(&payload, &key).expect("encode");

        assert!(matches!(
            decode_autofill_index(&blob, &payload.vault_id, &wrong_key),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));
        assert!(matches!(
            decode_autofill_index(&blob, "wrong-vault-id", &key),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));

        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            decode_autofill_index(&blob, &payload.vault_id, &key),
            Err(MobileFfiError::AuthOrDecryptFailed(_))
        ));

        let oversized = vec![0u8; MAX_AUTOFILL_INDEX_BYTES + 1];
        assert!(matches!(
            decode_autofill_index(&oversized, &payload.vault_id, &key),
            Err(MobileFfiError::SizeLimitExceeded(_))
        ));
    }

    #[test]
    fn domain_matching_enforces_label_and_public_suffix_boundaries() {
        let payload = sample_payload();

        assert_eq!(match_domain(&payload, "https://github.com/login").len(), 1);
        assert_eq!(match_domain(&payload, "gist.github.com").len(), 1);
        assert!(match_domain(&payload, "evilgithub.com").is_empty());

        // 双段公共后缀 co.uk / com.cn 绝不可匹配任意站点，也不得作为查询锚点
        let bbc_hits = match_domain(&payload, "news.bbc.co.uk");
        assert_eq!(bbc_hits.len(), 1);
        assert_eq!(bbc_hits[0].entity_id, "e-bbc");

        assert!(match_domain(&payload, "other.co.uk").is_empty());
        assert!(match_domain(&payload, "co.uk").is_empty());
        assert!(match_domain(&payload, "example.com.cn").is_empty());
        assert!(match_domain(&payload, "com.cn").is_empty());
    }
}
