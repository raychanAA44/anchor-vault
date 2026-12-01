//! CH-16 地址指纹 v1：拉丁 / CJK（中/日独立规则）双轨归一化 + 未知语系降级哈希。
//!
//! 本模块只做**确定性本地计算**，不发起任何网络请求、不调用地理编码服务。
//! 指纹用于防关联审计与风险传导，不替代地址簿原始字段。

use crate::core::crypto::sha256_hex;
use crate::core::entities::FingerprintAlgo;

const LATIN_ABBREVIATIONS: &[(&str, &str)] = &[
    ("st", "street"),
    ("str", "street"),
    ("rd", "road"),
    ("ave", "avenue"),
    ("av", "avenue"),
    ("blvd", "boulevard"),
    ("ln", "lane"),
    ("dr", "drive"),
    ("ct", "court"),
    ("pl", "place"),
    ("sq", "square"),
    ("ste", "suite"),
    ("apt", "apartment"),
    ("fl", "floor"),
    ("bldg", "building"),
];

/// 对完整地址做归一化并生成 `avfp1_<32 hex>` 指纹。
pub fn fingerprint_address(country_code: &str, address: &str) -> (FingerprintAlgo, String, String) {
    let algo = detect_script(address);
    let normalized = normalize(algo, country_code, address);
    let digest = sha256_hex(normalized.as_bytes());
    let fingerprint = format!("avfp1_{}", &digest[..32]);
    (algo, normalized, fingerprint)
}

pub fn detect_script(input: &str) -> FingerprintAlgo {
    let mut cjk = 0usize;
    let mut letters = 0usize;
    let mut has_kana = false;

    for ch in input.chars() {
        if ch.is_alphabetic() {
            letters += 1;
        }
        if is_cjk(ch) {
            cjk += 1;
        }
        if is_kana(ch) {
            has_kana = true;
        }
    }

    if letters > 0 && (cjk as f64 / letters as f64) > 0.30 {
        if has_kana {
            FingerprintAlgo::CjkJaV1
        } else {
            FingerprintAlgo::CjkZhV1
        }
    } else if cjk > 0 && letters == 0 {
        FingerprintAlgo::CjkZhV1
    } else if input.chars().any(|ch| ch.is_ascii_alphabetic()) {
        FingerprintAlgo::LatinV1
    } else {
        FingerprintAlgo::FallbackSha256V1
    }
}

pub fn normalize(algo: FingerprintAlgo, country_code: &str, input: &str) -> String {
    match algo {
        FingerprintAlgo::LatinV1 => normalize_latin(country_code, input),
        FingerprintAlgo::CjkZhV1 | FingerprintAlgo::CjkJaV1 => normalize_cjk(input),
        FingerprintAlgo::FallbackSha256V1 => normalize_fallback(input),
    }
}

fn normalize_latin(country_code: &str, input: &str) -> String {
    let lowered = input.to_lowercase();
    let mut cleaned = String::with_capacity(lowered.len());
    for ch in lowered.chars() {
        if ch.is_alphanumeric() {
            cleaned.push(ch);
        } else {
            cleaned.push(' ');
        }
    }

    let mut tokens: Vec<String> = cleaned
        .split_whitespace()
        .map(|token| {
            LATIN_ABBREVIATIONS
                .iter()
                .find(|(short, _)| *short == token)
                .map(|(_, long)| (*long).to_string())
                .unwrap_or_else(|| token.to_string())
        })
        .collect();

    // 国家码参与归一化，避免同街名跨国家误判为同一指纹。
    let country = country_code.trim().to_uppercase();
    if !country.is_empty() {
        tokens.insert(0, country);
    }
    tokens.join(" ")
}

fn normalize_cjk(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        // 全角数字/拉丁转半角；保留汉字、假名与数字字母，其余视为分隔符。
        let normalized = match ch {
            '\u{3000}' => ' ',
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch),
            _ => ch,
        };
        if is_cjk(normalized) || is_kana(normalized) || normalized.is_alphanumeric() {
            out.extend(normalized.to_lowercase());
        }
    }
    out
}

fn normalize_fallback(input: &str) -> String {
    input
        .trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2FA1F
    )
}

fn is_kana(ch: char) -> bool {
    matches!(ch as u32, 0x3040..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9F)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin_abbreviations_and_punctuation_are_equivalent() {
        let a = fingerprint_address("US", "123 Main St., Apt 4B");
        let b = fingerprint_address("US", "123 main street apartment 4b");
        assert_eq!(a.0, FingerprintAlgo::LatinV1);
        assert_eq!(a.2, b.2);
    }

    #[test]
    fn country_code_is_part_of_latin_fingerprint() {
        let us = fingerprint_address("US", "123 Main Street");
        let ca = fingerprint_address("CA", "123 Main Street");
        assert_ne!(us.2, ca.2);
    }

    #[test]
    fn cjk_fullwidth_and_halfwidth_are_equivalent() {
        let a = fingerprint_address("CN", "上海市浦东新区世纪大道１００号");
        let b = fingerprint_address("CN", "上海市浦东新区世纪大道100号");
        assert_eq!(a.0, FingerprintAlgo::CjkZhV1);
        assert_eq!(a.2, b.2);
    }

    #[test]
    fn japanese_kana_triggers_independent_rule() {
        let (algo, _, _) =
            fingerprint_address("JP", "東京都渋谷区神南１丁目１９－１１ サーバービル");
        assert_eq!(algo, FingerprintAlgo::CjkJaV1);
    }

    #[test]
    fn fingerprint_shape_is_stable() {
        let (_, _, fp) = fingerprint_address("US", "1 Infinite Loop");
        assert!(fp.starts_with("avfp1_"));
        assert_eq!(fp.len(), 6 + 32);
        assert!(fp[6..].bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
