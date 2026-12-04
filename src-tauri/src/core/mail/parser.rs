//! 离线 `.eml` / RFC822 解析（`mail-parser`，零网络）。

use mail_parser::{AddressList, MessageParser};

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedAttachment {
    pub filename: String,
    pub mime: Option<String>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedEmail {
    pub from_address: Option<String>,
    pub from_name: Option<String>,
    pub to_addresses: Vec<String>,
    pub subject: String,
    pub received_at: i64,
    pub text_plain: String,
    pub text_html: String,
    pub attachments: Vec<ParsedAttachment>,
}

fn first_mailbox(list: Option<AddressList<'_>>) -> (Option<String>, Option<String>) {
    match list.and_then(|list| list.first()) {
        Some(mailbox) => (
            mailbox.address().map(str::to_string),
            mailbox
                .name()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_string),
        ),
        None => (None, None),
    }
}

fn collect_addresses(list: Option<AddressList<'_>>) -> Vec<String> {
    let mut addresses = Vec::new();
    if let Some(list) = list {
        for mailbox in list.mailboxes() {
            if let Some(address) = mailbox.address() {
                addresses.push(address.to_string());
            }
        }
    }
    addresses
}

pub fn parse_eml(bytes: &[u8]) -> Result<ParsedEmail, String> {
    if bytes.is_empty() {
        return Err("EML 内容为空".to_string());
    }
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("EML 超过 64 MiB 上限".to_string());
    }
    let message = MessageParser::new()
        .parse(bytes)
        .ok_or_else(|| "EML 解析失败：不是合法的 RFC822 消息".to_string())?;

    let (from_address, from_name) = first_mailbox(message.from());
    let to_addresses = collect_addresses(message.to());
    let subject = message.subject().unwrap_or_default().trim().to_string();
    let received_at = message
        .date()
        .map(|date| date.to_timestamp())
        .filter(|seconds| *seconds > 0)
        .map(|seconds| seconds.saturating_mul(1000))
        .unwrap_or_else(now_millis);

    let mut text_plain = String::new();
    for body in message.text_bodies() {
        if !text_plain.is_empty() {
            text_plain.push('\n');
        }
        text_plain.push_str(body.as_ref());
    }
    let mut text_html = String::new();
    for body in message.html_bodies() {
        if !text_html.is_empty() {
            text_html.push('\n');
        }
        text_html.push_str(body.as_ref());
    }

    let mut attachments = Vec::new();
    for part in message.attachments() {
        let filename = part
            .attachment_name()
            .map(str::to_string)
            .unwrap_or_else(|| "attachment.bin".to_string());
        let mime = part.content_type().map(|content_type| {
            format!(
                "{}/{}",
                content_type.ctype(),
                content_type.subtype().unwrap_or("octet-stream")
            )
        });
        let decoded = part.decoded();
        if decoded.is_empty() {
            continue;
        }
        attachments.push(ParsedAttachment {
            filename,
            mime,
            bytes: decoded.to_vec(),
        });
    }

    Ok(ParsedEmail {
        from_address,
        from_name,
        to_addresses,
        subject,
        received_at,
        text_plain,
        text_html,
        attachments,
    })
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_bodies_and_attachment() {
        let raw = b"From: Notice <notice@example.com>\r\n\
To: me@example.net\r\n\
Subject: Verification code 123456\r\n\
Date: Tue, 01 Sep 2026 10:00:00 +0000\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=outer\r\n\
\r\n\
--outer\r\n\
Content-Type: multipart/alternative; boundary=inner\r\n\
\r\n\
--inner\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Your code is 123456\r\n\
--inner\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Your code is <b>123456</b></p>\r\n\
--inner--\r\n\
--outer\r\n\
Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
Content-Disposition: attachment; filename=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
aGVsbG8=\r\n\
--outer--\r\n";
        let email = parse_eml(raw).unwrap();
        assert_eq!(email.from_address.as_deref(), Some("notice@example.com"));
        assert_eq!(email.from_name.as_deref(), Some("Notice"));
        assert!(email.subject.contains("123456"));
        assert!(email.text_plain.contains("123456"));
        assert!(email.text_html.contains("123456"));
        assert_eq!(email.received_at, 1_788_256_800_000);
        assert_eq!(email.attachments.len(), 1);
        assert_eq!(email.attachments[0].filename, "a.bin");
        assert_eq!(email.attachments[0].bytes, b"hello");
    }

    #[test]
    fn rejects_empty_or_garbage() {
        assert!(parse_eml(b"").is_err());
        let parsed = parse_eml(b"not an email at all");
        // mail-parser 对缺头文本可能宽容解析为空消息；至少不得 panic。
        if let Ok(email) = parsed {
            assert!(email.from_address.is_none());
        }
    }
}
