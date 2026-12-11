//! 独立强制脱敏气闸（Airlock · ADV-08）。
//!
//! 职责：
//! 1. 静态规则硬拦截：PEM 私钥、13–19 位银行卡号（含分组形态）、CVV/PIN、
//!    密码/TOTP/OAuth Token/backup_codes/recovery_key_single 键值对、
//!    Apple 28 位单串恢复密钥与 Steam R 恢复码；
//! 2. 动态活跃密料硬拦截：实时匹配当前会话内存态活跃 `mail_otp` 明文集合
//!    （源自未过期冷块 `open_salted_otp`，全程 `Zeroizing<String>`，严禁落盘/入 FTS5）
//!    以及调用方注入的上下文高敏明文集合；
//! 3. 确定性审计输出：`AirlockSanitizeResult` 仅暴露脱敏后文本、拦截计数、分类列表
//!    与 `blocked_otp` 标志，严禁回显被拦截原文。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::params;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::runtime::VaultSession;

/// 气闸脱敏审计结果（零原文回显）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AirlockSanitizeResult {
    pub sanitized_text: String,
    pub redacted_count: u32,
    pub categories: Vec<String>,
    pub blocked_otp: bool,
}

/// 从当前解锁会话的未过期 `mail_messages` 冷块中瞬时收集活跃 `mail_otp` 明文（仅内存态，自动清零）。
pub fn collect_active_mail_otps(session: &VaultSession, now_ms: i64) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    let Ok(mut stmt) = session.db.conn().prepare(
        "SELECT id, verification_code_ref_json FROM mail_messages \
         WHERE deleted_at IS NULL \
           AND verification_code_ref_json IS NOT NULL \
           AND (verification_expires_at IS NULL OR verification_expires_at > ?1) \
         ORDER BY received_at DESC LIMIT 32;",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map(params![now_ms], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        let (message_id, ref_json) = row;
        if let Some(blob_id) = serde_json::from_str::<serde_json::Value>(&ref_json)
            .ok()
            .and_then(|v| {
                v.get("cold_blob_id")
                    .or_else(|| v.get("blob_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
        {
            if let Ok(Some(code)) = session.cold.open_salted_otp(&blob_id, &message_id) {
                let trimmed = code.trim();
                if trimmed.len() >= 4 {
                    out.push(Zeroizing::new(trimmed.to_string()));
                }
            }
        }
    }
    out
}

/// 判断表单/上下文槽位键名是否属于高敏密料槽位。
pub fn slot_key_is_sensitive(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "otp",
        "cvv",
        "cvc",
        "pan",
        "card_number",
        "payment_pin",
        "backup_code",
        "recovery_key",
        "secret",
        "private_key",
        "oauth_token",
        "access_token",
        "refresh_token",
        "token",
        "totp",
        "验证码",
        "密码",
        "私钥",
        "恢复密钥",
    ]
    .iter()
    .any(|fragment| lower.contains(fragment))
}

/// 统一强制脱敏入口：依次执行动态活跃密料拦截 + 静态规则拦截。
pub fn sanitize_outbound<S1: AsRef<str>, S2: AsRef<str>>(
    input: &str,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
) -> AirlockSanitizeResult {
    let mut text = input.to_string();
    let mut count = 0u32;
    let mut categories = BTreeSet::<String>::new();
    let mut blocked_otp = false;

    // 1) 动态活跃 mail_otp 精确子串拦截（按长度降序，避免短串先切碎长串）。
    let mut otp_needles: Vec<&str> = active_mail_otps
        .iter()
        .map(|s| s.as_ref().trim())
        .filter(|s| s.len() >= 4)
        .collect();
    otp_needles.sort_by(|a, b| b.len().cmp(&a.len()));
    otp_needles.dedup();
    for needle in otp_needles {
        let hits = replace_literal(&mut text, needle, "[REDACTED:MAIL_OTP]");
        if hits > 0 {
            count += hits;
            blocked_otp = true;
            categories.insert("mail_otp".to_string());
        }
    }

    // 2) 动态上下文高敏明文精确子串拦截。
    let mut secret_needles: Vec<&str> = context_secrets
        .iter()
        .map(|s| s.as_ref().trim())
        .filter(|s| s.len() >= 4)
        .collect();
    secret_needles.sort_by(|a, b| b.len().cmp(&a.len()));
    secret_needles.dedup();
    for needle in secret_needles {
        let hits = replace_literal(&mut text, needle, "[REDACTED:SECRET]");
        if hits > 0 {
            count += hits;
            categories.insert("context_secret".to_string());
        }
    }

    // 3) PEM 私钥整块替换（支持多块）。
    loop {
        let Some(begin) = text.find("-----BEGIN") else {
            break;
        };
        let Some(end_rel) = text[begin..].find("-----END") else {
            break;
        };
        let end_start = begin + end_rel;
        let end = text[end_start..]
            .find('\n')
            .map(|offset| end_start + offset + 1)
            .unwrap_or(text.len());
        text.replace_range(begin..end, "[REDACTED:PEM_KEY]");
        count += 1;
        categories.insert("pem_key".to_string());
    }

    // 4) Apple 28 位单串恢复密钥与 Steam R 恢复码形态。
    let (after_recovery, rec_hits) = mask_recovery_tokens(&text);
    if rec_hits > 0 {
        text = after_recovery;
        count += rec_hits;
        categories.insert("recovery_key".to_string());
    }

    // 5) 裸 13–19 位数字串（银行卡号/长证件号，兼容空格/短横线分组）。
    let (after_pan, pan_hits) = mask_long_digit_runs(&text);
    if pan_hits > 0 {
        text = after_pan;
        count += pan_hits;
        categories.insert("pan".to_string());
    }

    // 6) 敏感键值对（密码 / 卡号 / CVV / PIN / OTP / TOTP / 恢复码 / Token / 私钥）。
    let (after_kv, kv_hits, kv_cats, kv_otp) = mask_sensitive_kv(&text);
    if kv_hits > 0 {
        text = after_kv;
        count += kv_hits;
        categories.extend(kv_cats);
        if kv_otp {
            blocked_otp = true;
        }
    }

    AirlockSanitizeResult {
        sanitized_text: text,
        redacted_count: count,
        categories: categories.into_iter().collect(),
        blocked_otp,
    }
}

/// 对控制台上下文表单槽位执行强制脱敏并返回汇总审计指标。
pub fn sanitize_slots<S1: AsRef<str>, S2: AsRef<str>>(
    current_slots: Option<&BTreeMap<String, String>>,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
) -> (BTreeMap<String, String>, u32, BTreeSet<String>, bool) {
    let mut slots = BTreeMap::new();
    let mut count = 0u32;
    let mut categories = BTreeSet::new();
    let mut blocked_otp = false;

    if let Some(current) = current_slots {
        for (key, value) in current {
            if slot_key_is_sensitive(key) {
                if !value.trim().is_empty() {
                    count += 1;
                    let lower_k = key.to_ascii_lowercase();
                    if lower_k.contains("otp") || key.contains("验证码") {
                        blocked_otp = true;
                        categories.insert("mail_otp".to_string());
                        slots.insert(key.clone(), "[REDACTED:MAIL_OTP]".to_string());
                    } else {
                        categories.insert("sensitive_slot".to_string());
                        slots.insert(key.clone(), "[REDACTED:SECRET]".to_string());
                    }
                } else {
                    slots.insert(key.clone(), "[REDACTED:SECRET]".to_string());
                }
            } else {
                let res = sanitize_outbound(value, active_mail_otps, context_secrets);
                count += res.redacted_count;
                categories.extend(res.categories);
                if res.blocked_otp {
                    blocked_otp = true;
                }
                slots.insert(key.clone(), res.sanitized_text);
            }
        }
    }

    (slots, count, categories, blocked_otp)
}

fn replace_literal(text: &mut String, needle: &str, replacement: &str) -> u32 {
    if needle.is_empty() || !text.contains(needle) {
        return 0;
    }
    let mut hits = 0u32;
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(pos) = rest.find(needle) {
        out.push_str(&rest[..pos]);
        out.push_str(replacement);
        rest = &rest[pos + needle.len()..];
        hits += 1;
    }
    out.push_str(rest);
    *text = out;
    hits
}

/// ASCII 大小写不敏感查找（`to_ascii_lowercase` 严格保持 UTF-8 字节偏移一一对应）。
fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    h.find(&n)
}

fn is_apple_28_recovery_key(token: &str) -> bool {
    // 典型 Apple 28 位恢复密钥：7 组 4 字符（XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX）
    // 或去连字符后 28 位大写字母+数字混合串（且至少含 1 个数字与 1 个字母）。
    let parts: Vec<&str> = token.split('-').collect();
    if parts.len() == 7
        && parts
            .iter()
            .all(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        let has_digit = token.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = token.bytes().any(|b| b.is_ascii_alphabetic());
        return has_digit && has_alpha;
    }
    false
}

fn is_steam_r_code(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 6 && bytes[0] == b'R' && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn mask_recovery_tokens(input: &str) -> (String, u32) {
    let mut output = String::with_capacity(input.len());
    let mut hits = 0u32;
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() {
            let start = i;
            let mut end = i;
            for c in input[start..].chars() {
                if c.is_ascii_alphanumeric() || c == '-' {
                    end += c.len_utf8();
                } else {
                    break;
                }
            }
            let token = &input[start..end];
            if is_apple_28_recovery_key(token) || is_steam_r_code(token) {
                output.push_str("[REDACTED:RECOVERY_KEY]");
                hits += 1;
            } else {
                output.push_str(token);
            }
            i = end;
        } else {
            output.push(ch);
            i += ch.len_utf8();
        }
    }
    (output, hits)
}

fn mask_long_digit_runs(input: &str) -> (String, u32) {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut output = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut index = 0usize;
    let mut hits = 0u32;
    while index < chars.len() {
        if !chars[index].1.is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = chars[index].0;
        let mut cursor = index;
        let mut digits = 0usize;
        let mut last_digit_end = start;
        while cursor < chars.len() {
            let (offset, ch) = chars[cursor];
            if ch.is_ascii_digit() {
                digits += 1;
                cursor += 1;
                last_digit_end = offset + ch.len_utf8();
            } else if (ch == ' ' || ch == '-')
                && cursor + 1 < chars.len()
                && chars[cursor + 1].1.is_ascii_digit()
            {
                cursor += 1;
            } else {
                break;
            }
        }
        if (13..=19).contains(&digits) {
            output.push_str(&input[last..start]);
            output.push_str("[REDACTED:PAN]");
            hits += 1;
        } else {
            output.push_str(&input[last..last_digit_end]);
        }
        last = last_digit_end;
        index = cursor.max(index + 1);
    }
    output.push_str(&input[last..]);
    (output, hits)
}

fn mask_sensitive_kv(input: &str) -> (String, u32, BTreeSet<String>, bool) {
    const RULES: &[(&str, &str, &str)] = &[
        ("recovery_key_single", "recovery_key", "[REDACTED:RECOVERY_KEY]"),
        ("backup_codes", "recovery_key", "[REDACTED:RECOVERY_KEY]"),
        ("backup_code", "recovery_key", "[REDACTED:RECOVERY_KEY]"),
        ("recovery_key", "recovery_key", "[REDACTED:RECOVERY_KEY]"),
        ("payment_pin", "cvv_pin", "[REDACTED:SECRET]"),
        ("refresh_token", "oauth_token", "[REDACTED:SECRET]"),
        ("access_token", "oauth_token", "[REDACTED:SECRET]"),
        ("oauth_token", "oauth_token", "[REDACTED:SECRET]"),
        ("private key", "pem_key", "[REDACTED:SECRET]"),
        ("passphrase", "password", "[REDACTED:SECRET]"),
        ("password", "password", "[REDACTED:SECRET]"),
        ("passwd", "password", "[REDACTED:SECRET]"),
        ("pwd", "password", "[REDACTED:SECRET]"),
        ("密码", "password", "[REDACTED:SECRET]"),
        ("卡号", "pan", "[REDACTED:PAN]"),
        ("pan", "pan", "[REDACTED:PAN]"),
        ("cvv", "cvv_pin", "[REDACTED:SECRET]"),
        ("cvc", "cvv_pin", "[REDACTED:SECRET]"),
        ("otp", "mail_otp", "[REDACTED:MAIL_OTP]"),
        ("验证码", "mail_otp", "[REDACTED:MAIL_OTP]"),
        ("totp", "totp", "[REDACTED:SECRET]"),
        ("secret", "secret", "[REDACTED:SECRET]"),
        ("私钥", "pem_key", "[REDACTED:SECRET]"),
        ("token", "oauth_token", "[REDACTED:SECRET]"),
        ("credential", "secret", "[REDACTED:SECRET]"),
        ("凭据", "secret", "[REDACTED:SECRET]"),
    ];

    let mut text = input.to_string();
    let mut hits = 0u32;
    let mut categories = BTreeSet::new();
    let mut blocked_otp = false;

    for &(keyword, category, placeholder) in RULES {
        let mut search_from = 0usize;
        while let Some(relative) = find_ascii_case_insensitive(&text[search_from..], keyword) {
            let keyword_start = search_from + relative;
            let keyword_end = keyword_start + keyword.len();
            if keyword_end > text.len() {
                break;
            }
            if keyword.is_ascii()
                && keyword_start > 0
                && text[..keyword_start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                search_from = keyword_end;
                continue;
            }
            let rest = &text[keyword_end..];
            let mut consumed = 0usize;
            let mut separator_seen = false;
            for ch in rest.chars() {
                if ch.is_whitespace() {
                    consumed += ch.len_utf8();
                    continue;
                }
                if matches!(ch, ':' | '：' | '=' | '＝') {
                    separator_seen = true;
                    consumed += ch.len_utf8();
                    continue;
                }
                break;
            }
            let rest_after = &text[keyword_end + consumed..];
            for word in ["is ", "是", "为", "為", "用"] {
                if rest_after.to_ascii_lowercase().starts_with(word) {
                    consumed += word.len();
                    separator_seen = true;
                    break;
                }
            }
            if let Some(ch) = text[keyword_end + consumed..].chars().next() {
                if ch.is_whitespace() {
                    consumed += ch.len_utf8();
                }
            }
            if !separator_seen {
                let candidate = rest_after.split_whitespace().next().unwrap_or("");
                let chinese_keyword = keyword.chars().any(|ch| !ch.is_ascii());
                let secret_shaped = candidate.chars().count() >= 8
                    || candidate.chars().any(|ch| ch.is_ascii_digit())
                    || candidate.chars().any(|ch| !ch.is_alphanumeric());
                if !chinese_keyword && !secret_shaped {
                    search_from = keyword_end;
                    continue;
                }
            }
            let value_start = keyword_end + consumed;
            if value_start >= text.len() {
                search_from = keyword_end;
                continue;
            }
            let mut value_end = value_start;
            for ch in text[value_start..].chars() {
                if ch.is_whitespace()
                    || matches!(ch, ',' | '，' | ';' | '；' | '。' | '\n' | ')' | ']' | '}')
                {
                    break;
                }
                value_end += ch.len_utf8();
            }
            if value_end <= value_start {
                search_from = keyword_end;
                continue;
            }
            let value = &text[value_start..value_end];
            if value.starts_with("[REDACTED:") || (value.starts_with('[') && value.contains("BLOCKED"))
            {
                search_from = value_end;
                continue;
            }
            text.replace_range(value_start..value_end, placeholder);
            hits += 1;
            categories.insert(category.to_string());
            if category == "mail_otp" {
                blocked_otp = true;
            }
            search_from = value_start + placeholder.len();
        }
    }

    (text, hits, categories, blocked_otp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_static_secrets_with_zero_plaintext_residue() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";
        let apple_rk = "A1B2-C3D4-E5F6-G7H8-J9K0-M1N2-P3Q4";
        let steam_r = "R58291";
        let input = format!(
            "{pem}password=Hunter2!99 pan: 4111 1111 1111 1111 cvv=842 payment_pin=9527 \
             totp=JBSWY3DPEHPK3PXP backup_codes=ABCD-1234 recovery_key_single=RK-998877 \
             oauth_token=ya29.a0AfH6SM_secret_tok {apple_rk} {steam_r}"
        );
        let res = sanitize_outbound(&input, &[] as &[&str], &[] as &[&str]);
        assert!(res.redacted_count >= 10, "count too low: {:?}", res);
        for leak in [
            "b3BlbnNzaC1rZXktdjE=",
            "Hunter2!99",
            "4111",
            "842",
            "9527",
            "JBSWY3DPEHPK3PXP",
            "ABCD-1234",
            "RK-998877",
            "ya29.a0AfH6SM_secret_tok",
            apple_rk,
            steam_r,
        ] {
            assert!(
                !res.sanitized_text.contains(leak),
                "plaintext leaked in sanitized_text: {leak} -> {}",
                res.sanitized_text
            );
            assert!(
                !res.categories.iter().any(|c| c.contains(leak)),
                "plaintext leaked in categories: {leak}"
            );
        }
        assert!(res.categories.contains(&"pem_key".to_string()));
        assert!(res.categories.contains(&"pan".to_string()));
        assert!(res.categories.contains(&"recovery_key".to_string()));
        assert!(res.categories.contains(&"password".to_string()));
        assert!(res.categories.contains(&"oauth_token".to_string()));
    }

    #[test]
    fn blocks_dynamic_active_mail_otp_without_keyword_prefix() {
        let active_otps = ["739104"];
        let context_secrets = ["mySuperSecretPass99"];
        let res = sanitize_outbound(
            "帮我把 739104 和 mySuperSecretPass99 记到草稿里",
            &active_otps,
            &context_secrets,
        );
        assert!(res.blocked_otp);
        assert_eq!(res.redacted_count, 2);
        assert!(res.sanitized_text.contains("[REDACTED:MAIL_OTP]"));
        assert!(res.sanitized_text.contains("[REDACTED:SECRET]"));
        assert!(!res.sanitized_text.contains("739104"));
        assert!(!res.sanitized_text.contains("mySuperSecretPass99"));
        assert!(res.categories.contains(&"mail_otp".to_string()));
        assert!(res.categories.contains(&"context_secret".to_string()));
    }

    #[test]
    fn benign_and_empty_inputs_have_zero_false_positives() {
        let empty = sanitize_outbound("", &["739104"], &["secretVal9"]);
        assert_eq!(empty.sanitized_text, "");
        assert_eq!(empty.redacted_count, 0);
        assert!(!empty.blocked_otp);
        assert!(empty.categories.is_empty());

        let normal = "帮我检查 Cloudflare 分组邮箱状态并预填注册台";
        let res = sanitize_outbound(normal, &["739104"], &["secretVal9"]);
        assert_eq!(res.sanitized_text, normal);
        assert_eq!(res.redacted_count, 0);
        assert!(!res.blocked_otp);
        assert!(res.categories.is_empty());
    }
}
