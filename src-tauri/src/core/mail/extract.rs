//! 确定性邮件信号提取（0 LLM）：事件分类、OTP、票据号、错误码、商户/金额、外链脱敏。
//!
//! 关键红线：OTP 数字必须在写入关系表与 FTS5 之前从 subject / from.name / summary 中擦除，
//! 本模块只负责提取与摘要，擦除由 `ingest` 统一执行。

use crate::core::entities::MailEventClass;
use crate::mail::parser::ParsedEmail;
use crate::mail::sanitize::SanitizedContent;

pub const OTP_MASK: &str = "••••••";

#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedMail {
    pub event_class: MailEventClass,
    pub otp_code: Option<String>,
    /// 全部命中 OTP 语义的候选码（正文与主题），用于全量脱敏而非只擦首个。
    pub otp_candidates: Vec<String>,
    pub otp_masked_hint: Option<String>,
    pub confirm_links_redacted: Vec<String>,
    pub ticket_numbers: Vec<String>,
    pub error_codes: Vec<String>,
    pub merchant: Option<String>,
    pub amount_minor: Option<u64>,
    pub currency: Option<String>,
    pub cycle: Option<String>,
    pub next_renewal_at: Option<String>,
    pub platform_id: Option<String>,
    pub detected_domain: Option<String>,
    pub summary_text: String,
}

fn push_unique(target: &mut Vec<String>, value: String, max: usize) {
    if target.len() >= max || value.trim().is_empty() {
        return;
    }
    if !target.iter().any(|existing| existing == &value) {
        target.push(value);
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn digit_runs(text: &str) -> Vec<(usize, String)> {
    let bytes = text.as_bytes();
    let mut runs = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor].is_ascii_digit() {
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }
            let len = cursor - start;
            if (4..=8).contains(&len) {
                // 排除更长数字串的片段（如卡号/长订单号）。
                let before_digit = start > 0 && bytes[start - 1].is_ascii_digit();
                let after_digit = cursor < bytes.len() && bytes[cursor].is_ascii_digit();
                if !before_digit && !after_digit {
                    runs.push((start, text[start..cursor].to_string()));
                }
            }
        } else {
            cursor += 1;
        }
    }
    runs
}

fn otp_cues() -> &'static [&'static str] {
    &[
        "verification code",
        "security code",
        "passcode",
        "one-time",
        "one time",
        "otp",
        "code:",
        "code is",
        "use code",
        "验证码",
        "驗證碼",
        "动态码",
        "認証コード",
        "인증번호",
    ]
}

/// 返回所有命中 OTP 语义的数字候选（去重、保持出现顺序）。
pub fn extract_otp_candidates(subject: &str, text: &str) -> Vec<String> {
    let cues = otp_cues();
    let mut candidates = Vec::new();
    for (offset, code) in digit_runs(text) {
        let mut window_start = offset.saturating_sub(120);
        while window_start > 0 && !text.is_char_boundary(window_start) {
            window_start -= 1;
        }
        let mut window_end = (offset + code.len() + 120).min(text.len());
        while window_end < text.len() && !text.is_char_boundary(window_end) {
            window_end += 1;
        }
        let window = text[window_start..window_end].to_ascii_lowercase();
        if cues.iter().any(|cue| window.contains(cue)) {
            push_unique(&mut candidates, code, 32);
        }
    }
    // subject 中命中的 4..=8 位数字仅在主题自身含明确 OTP 语义时采纳；
    // 与正文候选合并后统一全量擦除。
    let subject_lower = subject.to_ascii_lowercase();
    if contains_any(
        &subject_lower,
        &["verification", "验证码", "驗證碼", "otp", "passcode"],
    ) {
        for (_, code) in digit_runs(subject) {
            push_unique(&mut candidates, code, 32);
        }
    }
    candidates
}

#[allow(dead_code)] // 保留单码便捷入口供外部/测试调用；主流程使用 candidates 全量擦除。
pub fn extract_otp(subject: &str, text: &str) -> Option<String> {
    extract_otp_candidates(subject, text).into_iter().next()
}

fn classify(subject: &str, text: &str, has_otp: bool) -> MailEventClass {
    let haystack = format!(
        "{}\n{}",
        subject.to_ascii_lowercase(),
        text.to_ascii_lowercase()
    );
    if has_otp
        || contains_any(
            &haystack,
            &[
                "verification code",
                "security code",
                "passcode",
                "one-time",
                "验证码",
                "驗證碼",
                "認証コード",
                "인증번호",
            ],
        )
    {
        return MailEventClass::VerificationCode;
    }
    if contains_any(
        &haystack,
        &[
            "security alert",
            "new login",
            "new sign-in",
            "password changed",
            "password reset",
            "suspicious",
            "unauthorized",
            "安全提醒",
            "异常登录",
        ],
    ) {
        return MailEventClass::SecurityAlert;
    }
    if contains_any(
        &haystack,
        &[
            "appeal",
            "case #",
            "case id",
            "ticket",
            "support request",
            "申诉",
            "工单",
        ],
    ) && !contains_any(
        &haystack,
        &[
            "receipt", "invoice", "charged", "payment", "billing", "发票", "账单",
        ],
    ) {
        return MailEventClass::AppealUpdate;
    }
    if contains_any(
        &haystack,
        &[
            "receipt",
            "invoice",
            "order confirmed",
            "payment received",
            "charged",
            "billing",
            "发票",
            "账单",
            "收据",
            "支付成功",
        ],
    ) {
        return MailEventClass::BillingReceipt;
    }
    if contains_any(
        &haystack,
        &[
            "account notice",
            "account update",
            "welcome to",
            "verify your email",
            "confirm your email",
            "账号",
            "账户通知",
        ],
    ) {
        return MailEventClass::AccountNotice;
    }
    if contains_any(
        &haystack,
        &[
            "unsubscribe",
            "newsletter",
            "promotion",
            "sale",
            "coupon",
            "discount",
            "优惠",
            "促销",
            "退订",
        ],
    ) {
        return MailEventClass::Marketing;
    }
    MailEventClass::Other
}

fn extract_ticket_numbers(text: &str) -> Vec<String> {
    let mut tickets = Vec::new();
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if cursor + 3 <= bytes.len() && &lower[cursor..cursor + 3] == "sr-" {
            let start = cursor;
            let mut end = cursor + 3;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            if end - start >= 6 {
                push_unique(&mut tickets, text[start..end].to_uppercase(), 5);
            }
            cursor = end;
            continue;
        }
        for prefix in ["case #", "case#", "case id:", "ticket #", "ticket:", "inc"] {
            if lower[cursor..].starts_with(prefix) {
                let mut end = cursor + prefix.len();
                while end < bytes.len() && bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                let value_start = end;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > value_start + 2 {
                    let mut value = String::new();
                    if prefix.starts_with("case") {
                        value.push_str("Case #");
                    } else if prefix.starts_with("ticket") {
                        value.push_str("Ticket ");
                    }
                    value.push_str(&text[value_start..end]);
                    push_unique(&mut tickets, value, 5);
                }
                cursor = end.max(cursor + 1);
                break;
            }
        }
        cursor += 1;
    }
    tickets
}

fn extract_error_codes(text: &str) -> Vec<String> {
    let mut codes = Vec::new();
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if lower[cursor..].starts_with("error code") || lower[cursor..].starts_with("error:") {
            let mut end = cursor
                + if lower[cursor..].starts_with("error code") {
                    10
                } else {
                    6
                };
            while end < bytes.len() && (bytes[end].is_ascii_whitespace() || bytes[end] == b'#') {
                end += 1;
            }
            let start = end;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
            {
                end += 1;
            }
            if end > start + 1 {
                push_unique(&mut codes, text[start..end].to_ascii_uppercase(), 5);
            }
            cursor = end.max(cursor + 1);
            continue;
        }
        if lower[cursor..].starts_with("err-") || lower[cursor..].starts_with("err_") {
            let mut end = cursor;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
            {
                end += 1;
            }
            if end > cursor + 4 {
                push_unique(&mut codes, text[cursor..end].to_ascii_uppercase(), 5);
            }
            cursor = end;
            continue;
        }
        cursor += 1;
    }
    codes
}

fn extract_links(text: &str) -> Vec<String> {
    let mut links = Vec::new();
    for scheme in ["https://", "http://"] {
        let lower = text.to_ascii_lowercase();
        let mut from = 0;
        while let Some(offset) = lower[from..].find(scheme) {
            let start = from + offset;
            let mut end = start;
            while end < text.len()
                && !text.as_bytes()[end].is_ascii_whitespace()
                && !matches!(text.as_bytes()[end], b'"' | b'\'' | b'<' | b'>' | b')')
            {
                end += 1;
            }
            let url = &text[start..end];
            let host = url
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .split('@')
                .next_back()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            if !host.is_empty() {
                push_unique(&mut links, format!("[link: {host}]"), 8);
            }
            from = end.max(start + 1);
        }
    }
    links
}

fn extract_amount(text: &str) -> (Option<u64>, Option<String>, Option<String>) {
    let currency_symbols = [
        ("JP¥", "JPY"),
        ("JPY", "JPY"),
        ("US$", "USD"),
        ("NT$", "TWD"),
        ("HK$", "HKD"),
        ("S$", "SGD"),
        ("A$", "AUD"),
        ("C$", "CAD"),
        ("RMB", "CNY"),
        ("CNY", "CNY"),
        ("USD", "USD"),
        ("EUR", "EUR"),
        ("GBP", "GBP"),
        ("SGD", "SGD"),
        ("AUD", "AUD"),
        ("CAD", "CAD"),
        ("CHF", "CHF"),
        ("KRW", "KRW"),
        ("TWD", "TWD"),
        ("HKD", "HKD"),
        ("¥", "CNY"),
        ("₩", "KRW"),
        ("$", "USD"),
        ("€", "EUR"),
        ("£", "GBP"),
    ];
    let mut merchant = None;
    for (symbol, code) in currency_symbols {
        if let Some(position) = text.find(symbol) {
            let tail = &text[position + symbol.len()..];
            let digits: String = tail
                .trim_start()
                .chars()
                .take_while(|ch| ch.is_ascii_digit() || *ch == ',' || *ch == '.')
                .collect();
            if let Some(amount) = parse_decimal_minor(&digits, code) {
                let before = text[..position].trim();
                if let Some(last_line) = before.lines().last() {
                    let trimmed = last_line.trim_matches(|ch: char| {
                        ch.is_whitespace() || matches!(ch, '-' | ':' | '|' | '·')
                    });
                    if !trimmed.is_empty() && trimmed.len() <= 80 {
                        merchant = Some(trimmed.to_string());
                    }
                }
                return (Some(amount), Some(code.to_string()), merchant);
            }
        }
    }
    for code in [
        "USD", "EUR", "GBP", "CNY", "JPY", "HKD", "SGD", "AUD", "CAD", "CHF", "KRW", "TWD",
    ] {
        if let Some(position) = text.find(code) {
            let tail = &text[position + code.len()..];
            let digits: String = tail
                .trim_start()
                .chars()
                .take_while(|ch| ch.is_ascii_digit() || *ch == ',' || *ch == '.')
                .collect();
            if let Some(amount) = parse_decimal_minor(&digits, code) {
                return (Some(amount), Some(code.to_string()), None);
            }
        }
    }
    (None, None, None)
}

fn parse_decimal_minor(raw: &str, currency: &str) -> Option<u64> {
    let cleaned = raw.trim().replace(',', "");
    if cleaned.is_empty() {
        return None;
    }
    let digits = crate::core::spend_guard::currency_minor_unit_digits(currency).unwrap_or(2);
    let mut parts = cleaned.splitn(2, '.');
    let major: u64 = parts.next()?.parse().ok()?;
    if digits == 0 {
        let frac_digit = parts
            .next()
            .and_then(|frac| frac.chars().find(|ch| ch.is_ascii_digit()))
            .and_then(|ch| ch.to_digit(10))
            .unwrap_or(0);
        return Some(if frac_digit >= 5 {
            major.saturating_add(1)
        } else {
            major
        });
    }
    let minor_part = parts.next().unwrap_or("0");
    let width = digits as usize;
    let minor: u64 = format!(
        "{:0<width$}",
        &minor_part[..minor_part.len().min(width)],
        width = width
    )
    .parse()
    .ok()?;
    major.checked_mul(10u64.checked_pow(digits as u32)?)?.checked_add(minor)
}

pub fn extract_amount_and_currency(text: &str) -> (Option<u64>, Option<String>, Option<String>) {
    extract_amount(text)
}

pub fn extract_domain_from_address(address: Option<&str>) -> Option<String> {
    let raw = address?
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim().trim_end_matches('>').to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())?;
    let parts: Vec<&str> = raw.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]))
    } else {
        Some(raw)
    }
}

pub fn infer_platform_from_domain(domain: &str) -> Option<String> {
    let d = domain.trim().to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    let mapped = match d.as_str() {
        "spotify.com" => "spotify",
        "openai.com" => "openai",
        "anthropic.com" | "claude.ai" => "claude",
        "github.com" => "github",
        "cloudflare.com" => "cloudflare",
        "google.com" | "youtube.com" => "google",
        "apple.com" | "icloud.com" => "apple",
        "microsoft.com" | "live.com" | "outlook.com" => "microsoft",
        "amazon.com" | "aws.amazon.com" => "aws",
        "figma.com" => "figma",
        "notion.so" => "notion",
        "netflix.com" => "netflix",
        "stripe.com" => "stripe",
        "vercel.com" => "vercel",
        "x.com" | "twitter.com" => "x",
        "discord.com" => "discord",
        "cursor.com" | "cursor.sh" => "cursor",
        _ => d.split('.').next().unwrap_or(""),
    };
    if mapped.is_empty() {
        None
    } else {
        Some(mapped.to_string())
    }
}

pub fn extract_billing_cycle(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if contains_any(
        &lower,
        &["yearly", "annual", "annually", "/yr", "per year", "年付", "按年", "年度"],
    ) {
        return Some("yearly".to_string());
    }
    if contains_any(
        &lower,
        &["quarterly", "every 3 months", "季付", "按季", "季度"],
    ) {
        return Some("quarterly".to_string());
    }
    if contains_any(
        &lower,
        &["one-time", "one time", "single purchase", "一次性", "单次购买"],
    ) {
        return Some("one_time".to_string());
    }
    if contains_any(
        &lower,
        &["monthly", "/mo", "per month", "every month", "月付", "按月", "包月", "每月"],
    ) {
        return Some("monthly".to_string());
    }
    None
}

fn parse_iso_date_at(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    for i in 0..=bytes.len() - 10 {
        if bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 4] == b'-'
            && bytes[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && bytes[i + 7] == b'-'
            && bytes[i + 8..i + 10].iter().all(u8::is_ascii_digit)
        {
            let y: u32 = s[i..i + 4].parse().ok()?;
            let m: u32 = s[i + 5..i + 7].parse().ok()?;
            let d: u32 = s[i + 8..i + 10].parse().ok()?;
            if (2000..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                return Some(format!("{y:04}-{m:02}-{d:02}T00:00:00.000Z"));
            }
        }
    }
    None
}

pub fn extract_next_renewal_at(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let anchors = [
        "next renewal",
        "renews on",
        "next billing",
        "renewal date",
        "下次续费",
        "续费日期",
        "到期日",
    ];
    for anchor in anchors {
        if let Some(pos) = lower.find(anchor) {
            let window: String = lower[pos..].chars().take(96).collect();
            if let Some(iso) = parse_iso_date_at(&window) {
                return Some(iso);
            }
        }
    }
    None
}

fn domain_of(address: Option<&str>) -> Option<String> {
    address
        .and_then(|value| value.rsplit_once('@'))
        .map(|(_, domain)| domain.to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())
}

fn summarize(
    email: &ParsedEmail,
    event_class: &MailEventClass,
    merchant: Option<&str>,
    amount_minor: Option<u64>,
    currency: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    if let Some(marketing) = merchant {
        parts.push(marketing.to_string());
    }
    if let Some(amount) = amount_minor {
        let currency = currency.unwrap_or("");
        let formatted = crate::core::spend_guard::format_amount_minor_to_major(
            currency,
            amount as i64,
        )
        .unwrap_or_else(|_| format!("{currency} {}.{:02}", amount / 100, amount % 100));
        parts.push(formatted);
    }
    if parts.is_empty() {
        if email.subject.trim().is_empty() {
            parts.push(format!("{event_class:?}"));
        } else {
            parts.push(email.subject.trim().to_string());
        }
    } else if !email.subject.trim().is_empty() {
        parts.push(email.subject.trim().to_string());
    }
    parts.join(" · ").chars().take(160).collect()
}

pub fn extract(email: &ParsedEmail, sanitized: &SanitizedContent) -> ExtractedMail {
    let combined_text = format!(
        "{}\n{}\n{}",
        email.text_plain, sanitized.plain_text, email.text_html
    );
    let otp_candidates = extract_otp_candidates(&email.subject, &combined_text);
    let otp_code = otp_candidates.first().cloned();
    let event_class = classify(&email.subject, &combined_text, otp_code.is_some());
    let detected_domain = domain_of(email.from_address.as_deref());
    let root_domain = extract_domain_from_address(email.from_address.as_deref());
    let platform_id = root_domain
        .as_deref()
        .and_then(infer_platform_from_domain);
    let (amount_minor, currency, merchant) = extract_amount(&combined_text);
    let cycle = extract_billing_cycle(&format!("{}\n{}", email.subject, combined_text));
    let next_renewal_at = extract_next_renewal_at(&format!("{}\n{}", email.subject, combined_text));
    let summary_text = summarize(
        email,
        &event_class,
        merchant.as_deref(),
        amount_minor,
        currency.as_deref(),
    );
    ExtractedMail {
        event_class,
        otp_code,
        otp_candidates,
        otp_masked_hint: Some(OTP_MASK.to_string()),
        confirm_links_redacted: extract_links(&combined_text),
        ticket_numbers: extract_ticket_numbers(&combined_text),
        error_codes: extract_error_codes(&combined_text),
        merchant,
        amount_minor,
        currency,
        cycle,
        next_renewal_at,
        platform_id,
        detected_domain,
        summary_text,
    }
}

/// 全量擦除所有 OTP 候选码（含摘要/主题/发件人名/正文），统一替换为 6 个圆点。
pub fn redact_otp_digits_many(value: &str, candidates: &[String]) -> String {
    let mut redacted = value.to_string();
    // 长码优先，避免 4 位候选先替换掉 6 位码的一部分。
    let mut ordered: Vec<&str> = candidates
        .iter()
        .map(String::as_str)
        .filter(|code| !code.is_empty())
        .collect();
    ordered.sort_by_key(|code| std::cmp::Reverse(code.len()));
    for code in ordered {
        if redacted.contains(code) {
            redacted = redacted.replace(code, OTP_MASK);
        }
    }
    redacted
}

/// 兼容单码调用点：擦除指定 OTP 数字。
#[allow(dead_code)]
pub fn redact_otp_digits(value: &str, otp: Option<&str>) -> String {
    match otp {
        Some(code) if !code.is_empty() => value.replace(code, OTP_MASK),
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_otp_only_with_cue_and_redacts() {
        assert_eq!(
            extract_otp("登录验证码", "您的验证码是 483920，10 分钟内有效。"),
            Some("483920".to_string())
        );
        assert_eq!(
            extract_otp("Thanks for your order", "Order 123456 has shipped"),
            None
        );
        assert_eq!(
            extract_otp("Your verification code", "Use code 7788 to continue"),
            Some("7788".to_string())
        );
        assert_eq!(
            redact_otp_digits("验证码 483920", Some("483920")),
            "验证码 ••••••"
        );
    }

    #[test]
    fn collects_all_otp_candidates_not_only_the_first() {
        let candidates = extract_otp_candidates(
            "Security 111111",
            "Your verification code is 111111. Backup code is 222222. Do not share.",
        );
        assert!(candidates.contains(&"111111".to_string()));
        assert!(candidates.contains(&"222222".to_string()));
        assert_eq!(
            redact_otp_digits_many("subject 111111 body 222222", &candidates),
            "subject •••••• body ••••••"
        );
    }

    #[test]
    fn classifies_and_extracts_ticket_error_and_amount() {
        let email = ParsedEmail {
            from_address: Some("billing@shop.example".to_string()),
            from_name: Some("Shop".to_string()),
            to_addresses: vec![],
            subject: "Your receipt".to_string(),
            received_at: 0,
            text_plain: "Case #44821 error code E-9911 charged $12.34".to_string(),
            text_html: String::new(),
            attachments: vec![],
        };
        let sanitized = SanitizedContent {
            html: String::new(),
            plain_text: String::new(),
            blocked_items: vec![],
            blocked_resource_count: 0,
            risk_flags: vec![],
        };
        let extracted = extract(&email, &sanitized);
        assert_eq!(extracted.event_class, MailEventClass::BillingReceipt);
        assert_eq!(extracted.amount_minor, Some(1234));
        assert_eq!(extracted.currency.as_deref(), Some("USD"));
        assert!(extracted
            .ticket_numbers
            .iter()
            .any(|value| value.contains("44821")));
        assert!(extracted
            .error_codes
            .iter()
            .any(|value| value.contains("E-9911")));
        assert_eq!(extracted.detected_domain.as_deref(), Some("shop.example"));
    }

    #[test]
    fn extracts_billing_cycle_renewal_and_platform_deterministically() {
        assert_eq!(
            extract_billing_cycle("Spotify Premium Monthly recurring $11.99"),
            Some("monthly".to_string())
        );
        assert_eq!(
            extract_billing_cycle("Annual GitHub Pro subscription"),
            Some("yearly".to_string())
        );
        assert_eq!(
            extract_billing_cycle("季度订阅账单"),
            Some("quarterly".to_string())
        );
        assert_eq!(
            extract_next_renewal_at("Next renewal date: 2027-01-09"),
            Some("2027-01-09T00:00:00.000Z".to_string())
        );
        assert_eq!(
            extract_domain_from_address(Some("billing@mail.spotify.com")),
            Some("spotify.com".to_string())
        );
        assert_eq!(
            infer_platform_from_domain("spotify.com"),
            Some("spotify".to_string())
        );
    }

    #[test]
    fn extracts_iso4217_jpy_zero_decimal_and_usd_two_decimal() {
        let (amount, currency, _) = extract_amount("Total JPY 1,280 billed monthly");
        assert_eq!(amount, Some(1280));
        assert_eq!(currency.as_deref(), Some("JPY"));

        let (amount, currency, _) = extract_amount("YouTube Premium JP¥1,280");
        assert_eq!(amount, Some(1280));
        assert_eq!(currency.as_deref(), Some("JPY"));

        let (amount, currency, _) = extract_amount("Charged USD 12.34 today");
        assert_eq!(amount, Some(1234));
        assert_eq!(currency.as_deref(), Some("USD"));

        for (text, code, expected) in [
            ("Invoice GBP £9.50 due", "GBP", 950u64),
            ("Receipt SGD S$18.90", "SGD", 1890),
            ("Billing AUD A$20.00", "AUD", 2000),
            ("Invoice CAD C$15.25", "CAD", 1525),
            ("Charge CHF 12.40", "CHF", 1240),
            ("Receipt KRW ₩15,000", "KRW", 15000),
            ("Receipt TWD NT$320", "TWD", 32000),
        ] {
            let (amount, currency, _) = extract_amount(text);
            assert_eq!(amount, Some(expected), "text={text}");
            assert_eq!(currency.as_deref(), Some(code), "text={text}");
        }

        assert_eq!(parse_decimal_minor("1,280", "JPY"), Some(1280));
        assert_eq!(parse_decimal_minor("15,000", "KRW"), Some(15000));
        assert_eq!(parse_decimal_minor("12.34", "USD"), Some(1234));
        assert_eq!(
            crate::core::spend_guard::format_amount_minor_to_major("JPY", 1280).unwrap(),
            "1280"
        );
    }
}
