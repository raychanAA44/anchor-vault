//! 只读 SD-JWT 披露解码与 `_sd` SHA-256 哈希核验（对齐桌面 `core/privacy_toolbox.rs` 口径）。
//!
//! * 解析 `<issuer_jwt>~<disc1>~...~[kb_jwt]`，不发起任何网络请求；
//! * 不验证签名，`signature_checked` 恒为 `false`，零私钥签发能力；
//! * 仅支持 `_sd_alg = "sha-256"`（缺省即 `sha-256`），其他算法一律拒止；
//! * 输出 JSON 字段名与桌面 `PrivacyDecodeSdJwtResponse` 100% 一致。

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::MobileFfiError;

pub const MAX_SD_JWT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdJwtDisclosureView {
    pub index: usize,
    pub digest_b64u: String,
    pub matched: bool,
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_name: Option<String>,
    pub claim_value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdJwtDecoded {
    pub issuer_header: Value,
    pub issuer_payload: Value,
    pub disclosures: Vec<SdJwtDisclosureView>,
    pub expected_digests: Vec<String>,
    pub unmatched_digests: Vec<String>,
    pub matched_disclosure_count: usize,
    pub unmatched_disclosure_count: usize,
    pub all_disclosures_matched: bool,
    pub all_digests_matched: bool,
    pub key_binding_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding_header: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding_payload: Option<Value>,
    pub sd_alg: String,
    pub signature_checked: bool,
}

fn format_err(message: impl Into<String>) -> MobileFfiError {
    MobileFfiError::FormatError(message.into())
}

fn b64u_decode(raw: &str) -> Result<Vec<u8>, MobileFfiError> {
    URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .or_else(|_| URL_SAFE.decode(raw.as_bytes()))
        .map_err(|_| format_err("SD-JWT Base64URL 解码失败（SD_JWT_BASE64URL_INVALID）"))
}

fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256_b64u(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    b64u_encode(&hasher.finalize())
}

fn parse_json_object(bytes: &[u8], label: &str) -> Result<Value, MobileFfiError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| format_err(format!("SD-JWT {label} JSON 解析失败（SD_JWT_JSON_INVALID）")))?;
    if !value.is_object() {
        return Err(format_err(format!(
            "SD-JWT {label} 必须为 JSON 对象（SD_JWT_JSON_INVALID）"
        )));
    }
    Ok(value)
}

fn parse_jwt_segments(jwt: &str, label: &str) -> Result<(Value, Value), MobileFfiError> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(format_err(format!(
            "SD-JWT {label} 必须为三段式 JWT（SD_JWT_JWT_INVALID）"
        )));
    }
    let header_bytes = b64u_decode(parts[0])?;
    let payload_bytes = b64u_decode(parts[1])?;
    let header = parse_json_object(&header_bytes, &format!("{label} header"))?;
    let payload = parse_json_object(&payload_bytes, &format!("{label} payload"))?;
    Ok((header, payload))
}

fn collect_sd_digests(value: &Value, out: &mut Vec<String>) -> Result<(), MobileFfiError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "_sd" {
                    if let Value::Array(items) = child {
                        for item in items {
                            if let Some(digest) = item.as_str() {
                                if out.iter().any(|existing| existing == digest) {
                                    return Err(format_err(
                                        "SD-JWT _sd 数组存在重复摘要（SD_JWT_DUPLICATE_DIGEST）",
                                    ));
                                }
                                out.push(digest.to_string());
                            }
                        }
                    }
                    continue;
                }
                if key == "..." {
                    if let Some(digest) = child.as_str() {
                        if out.iter().any(|existing| existing == digest) {
                            return Err(format_err(
                                "SD-JWT 披露摘要存在重复（SD_JWT_DUPLICATE_DIGEST）",
                            ));
                        }
                        out.push(digest.to_string());
                    }
                    continue;
                }
                collect_sd_digests(child, out)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_sd_digests(item, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_sd_jwt_issuer_header(header: &Value) -> Result<(), MobileFfiError> {
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        return Err(format_err(
            "SD-JWT issuer header 禁止 alg=none 或缺失 alg（SD_JWT_ALG_NONE_FORBIDDEN）",
        ));
    }
    if let Some(typ_val) = header.get("typ") {
        let Some(typ_raw) = typ_val.as_str() else {
            return Err(format_err(
                "SD-JWT issuer header typ 必须为字符串（SD_JWT_TYP_INVALID）",
            ));
        };
        let norm = typ_raw.trim().to_ascii_lowercase();
        let stripped = norm.strip_prefix("application/").unwrap_or(&norm);
        if !matches!(stripped, "dc+sd-jwt" | "sd+jwt" | "vc+sd-jwt") {
            return Err(format_err(format!(
                "SD-JWT issuer header typ 不受支持: {typ_raw}（SD_JWT_TYP_INVALID）"
            )));
        }
    }
    Ok(())
}

/// 只读解析 IETF SD-JWT：`<issuer_jwt>~<disc1>~<disc2>~[kb_jwt]`，按 SHA-256(disclosure) 校验 `_sd` 哈希匹配。
pub fn decode_sd_jwt_readonly(token: &str) -> Result<SdJwtDecoded, MobileFfiError> {
    if token.len() > MAX_SD_JWT_BYTES {
        return Err(MobileFfiError::SizeLimitExceeded(format!(
            "SD-JWT 体积超限: {} > {MAX_SD_JWT_BYTES} bytes",
            token.len()
        )));
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(format_err("SD-JWT 不得为空（SD_JWT_EMPTY）"));
    }
    let mut parts: Vec<&str> = trimmed.split('~').collect();
    while parts.last().map(|part| part.is_empty()).unwrap_or(false) {
        parts.pop();
    }
    if parts.is_empty() || parts[0].is_empty() {
        return Err(format_err(
            "SD-JWT 缺少 issuer JWT（SD_JWT_JWT_INVALID）",
        ));
    }
    let (issuer_header, issuer_payload) = parse_jwt_segments(parts[0], "issuer")?;
    validate_sd_jwt_issuer_header(&issuer_header)?;

    let sd_alg = issuer_payload
        .get("_sd_alg")
        .and_then(Value::as_str)
        .unwrap_or("sha-256")
        .to_ascii_lowercase();
    if sd_alg != "sha-256" {
        return Err(format_err(format!(
            "SD-JWT _sd_alg 仅支持 sha-256，实际 {sd_alg}（SD_JWT_UNSUPPORTED_SD_ALG）"
        )));
    }

    let mut disclosure_segments: Vec<&str> = Vec::new();
    let mut key_binding_jwt: Option<&str> = None;
    let rest = &parts[1..];
    if let Some((last, head)) = rest.split_last() {
        if !last.is_empty() && last.matches('.').count() == 2 {
            key_binding_jwt = Some(last);
            disclosure_segments.extend_from_slice(head);
        } else {
            disclosure_segments.extend_from_slice(rest);
        }
    }

    let mut expected_digests = Vec::new();
    collect_sd_digests(&issuer_payload, &mut expected_digests)?;

    let mut disclosures = Vec::with_capacity(disclosure_segments.len());
    let mut provided_digests = Vec::with_capacity(disclosure_segments.len());
    for (index, raw_segment) in disclosure_segments.iter().enumerate() {
        if raw_segment.is_empty() {
            return Err(format_err(
                "SD-JWT 包含空 Disclosure 段（SD_JWT_DISCLOSURE_INVALID）",
            ));
        }
        let bytes = b64u_decode(raw_segment)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
            format_err("SD-JWT Disclosure JSON 解析失败（SD_JWT_DISCLOSURE_INVALID）")
        })?;
        let arr = value.as_array().ok_or_else(|| {
            format_err("SD-JWT Disclosure 必须为 JSON 数组（SD_JWT_DISCLOSURE_INVALID）")
        })?;
        if arr.len() != 2 && arr.len() != 3 {
            return Err(format_err(
                "SD-JWT Disclosure 数组长度必须为 2 或 3（SD_JWT_DISCLOSURE_INVALID）",
            ));
        }
        let salt = arr[0].as_str().ok_or_else(|| {
            format_err("SD-JWT Disclosure salt 必须为字符串（SD_JWT_DISCLOSURE_INVALID）")
        })?;
        let (claim_name, claim_value) = if arr.len() == 3 {
            let name = arr[1].as_str().ok_or_else(|| {
                format_err(
                    "SD-JWT Disclosure claim_name 必须为字符串（SD_JWT_DISCLOSURE_INVALID）",
                )
            })?;
            (Some(name.to_string()), arr[2].clone())
        } else {
            (None, arr[1].clone())
        };
        let digest = sha256_b64u(raw_segment.as_bytes());
        let matched = expected_digests.iter().any(|item| item == &digest);
        if !provided_digests.iter().any(|item| item == &digest) {
            provided_digests.push(digest.clone());
        }
        disclosures.push(SdJwtDisclosureView {
            index,
            digest_b64u: digest,
            matched,
            salt: salt.to_string(),
            claim_name,
            claim_value,
        });
    }

    let unmatched_digests: Vec<String> = expected_digests
        .iter()
        .filter(|digest| !provided_digests.iter().any(|provided| &provided == digest))
        .cloned()
        .collect();
    let matched_disclosure_count = disclosures.iter().filter(|item| item.matched).count();
    let unmatched_disclosure_count = disclosures.len() - matched_disclosure_count;
    let all_disclosures_matched = unmatched_disclosure_count == 0;
    let all_digests_matched = unmatched_digests.is_empty();

    let (key_binding_present, key_binding_header, key_binding_payload) = match key_binding_jwt {
        Some(kb) => {
            let (kb_header, kb_payload) = parse_jwt_segments(kb, "key_binding")?;
            (true, Some(kb_header), Some(kb_payload))
        }
        None => (false, None, None),
    };

    Ok(SdJwtDecoded {
        issuer_header,
        issuer_payload,
        disclosures,
        expected_digests,
        unmatched_digests,
        matched_disclosure_count,
        unmatched_disclosure_count,
        all_disclosures_matched,
        all_digests_matched,
        key_binding_present,
        key_binding_header,
        key_binding_payload,
        sd_alg,
        signature_checked: false,
    })
}

/// 只读解码 SD-JWT 并序列化为与桌面 `PrivacyDecodeSdJwtResponse` 对齐的 JSON 字节。
pub fn decode_sd_jwt_json(token: &str) -> Result<Vec<u8>, MobileFfiError> {
    let decoded = decode_sd_jwt_readonly(token)?;
    serde_json::to_vec(&decoded)
        .map_err(|err| format_err(format!("SD-JWT 结果 JSON 序列化失败: {err}")))
}
