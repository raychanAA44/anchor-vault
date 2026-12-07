//! 零依赖纯 Rust RFC 3174 SHA-1 / RFC 2104 HMAC-SHA1 / Base32 / RFC 6238 TOTP。
//!
//! 专用于 Rust 侧内存派生 6 位 TOTP 并直写隐私剪贴板：长期种子全程保留在
//! `Zeroizing` 容器中，绝不离开 Rust 进程边界进入 WebView JS。

use zeroize::Zeroizing;

use crate::ipc::IpcError;

fn sha1(data: &[u8]) -> [u8; 20] {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Zeroizing::new(Vec::with_capacity(data.len() + 72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut w = Zeroizing::new([0u32; 80]);

    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 20]> {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        k_block[..20].copy_from_slice(&sha1(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner_in = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner_in.extend_from_slice(&*ipad);
    inner_in.extend_from_slice(msg);
    let inner = Zeroizing::new(sha1(&inner_in));

    let mut outer_in = Zeroizing::new([0u8; 84]);
    outer_in[..64].copy_from_slice(&*opad);
    outer_in[64..].copy_from_slice(&*inner);
    Zeroizing::new(sha1(&*outer_in))
}

fn extract_base32_token(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        if let Some((_, query)) = trimmed.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("secret") {
                        return v;
                    }
                }
            }
        }
    }
    trimmed
}

fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let token = extract_base32_token(raw);
    let mut out = Zeroizing::new(Vec::with_capacity(token.len() * 5 / 8 + 1));
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    let mut saw_pad = false;

    for byte in token.bytes() {
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'-') {
            continue;
        }
        if byte == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err(IpcError::invalid_argument("TOTP 种子 Base32 填充位置非法"));
        }
        let val: u32 = match byte {
            b'A'..=b'Z' => (byte - b'A') as u32,
            b'a'..=b'z' => (byte - b'a') as u32,
            b'2'..=b'7' => (byte - b'2' + 26) as u32,
            _ => {
                return Err(IpcError::invalid_argument(
                    "TOTP 种子包含非法 Base32 字符",
                ))
            }
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            out.push(((acc >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }

    if out.is_empty() {
        return Err(IpcError::invalid_argument("TOTP 种子解码后为空"));
    }
    Ok(out)
}

/// 依据 RFC 6238 计算 30 秒步长 6 位 SHA-1 TOTP 验证码（返回 `Zeroizing<String>`）。
pub(crate) fn derive_totp_sha1_6(
    secret: &str,
    unix_secs: u64,
) -> Result<Zeroizing<String>, IpcError> {
    let key = decode_base32_secret(secret)?;
    let counter = (unix_secs / 30).to_be_bytes();
    let digest = hmac_sha1(&key, &counter);
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    Ok(Zeroizing::new(format!("{:06}", binary % 1_000_000)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto;

    #[test]
    fn sha1_and_hmac_sha1_match_rfc_vectors() {
        assert_eq!(
            crypto::hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let mac = hmac_sha1(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            crypto::hex_encode(&*mac),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }

    #[test]
    fn rfc6238_official_vectors_match() {
        // RFC 6238 Appendix B: ASCII "12345678901234567890" == Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(derive_totp_sha1_6(SECRET, 59).unwrap().as_str(), "287082");
        assert_eq!(
            derive_totp_sha1_6(SECRET, 1_111_111_109).unwrap().as_str(),
            "081804"
        );
        assert_eq!(
            derive_totp_sha1_6(SECRET, 1_111_111_111).unwrap().as_str(),
            "050471"
        );
        assert_eq!(
            derive_totp_sha1_6(SECRET, 1_234_567_890).unwrap().as_str(),
            "005924"
        );
        assert_eq!(
            derive_totp_sha1_6(SECRET, 2_000_000_000).unwrap().as_str(),
            "279037"
        );

        // 支持小写、分隔符、填充及 otpauth URI 包装。
        assert_eq!(
            derive_totp_sha1_6("  gezd-gnbv gy3t qojq gezd gnbv gy3t qojq==== ", 59)
                .unwrap()
                .as_str(),
            "287082"
        );
        assert_eq!(
            derive_totp_sha1_6(
                "otpauth://totp/Anchor:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Anchor",
                59
            )
            .unwrap()
            .as_str(),
            "287082"
        );
    }

    #[test]
    fn invalid_totp_secrets_are_rejected() {
        assert!(derive_totp_sha1_6("", 59).is_err());
        assert!(derive_totp_sha1_6("====", 59).is_err());
        assert!(derive_totp_sha1_6("INVALID!189", 59).is_err());
        assert!(derive_totp_sha1_6("GEZD=GNBV", 59).is_err());
    }
}
