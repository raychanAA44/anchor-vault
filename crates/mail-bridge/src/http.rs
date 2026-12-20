//! Minimal synchronous HTTP/1.1 client used only for OAuth token exchange,
//! Cloudflare Worker feeds and opt-in remote images.
//!
//! This module deliberately does **not** implement redirects, compression,
//! connection reuse or speculative request bodies. It is a one-shot,
//! proxy-required, strict-framing client:
//! * HTTPS only, port 443 only, public hostnames only (no IP literals);
//! * always `Connection: close` + `Accept-Encoding: identity`;
//! * any `3xx` fails closed;
//! * headers are capped at 16 KiB and bodies are streamed under a byte budget.

use std::io::{BufRead, BufReader, Read, Write};

use crate::protocol::ProxyEndpoint;
use crate::socks5::{connect_via_proxy, Deadline};
use crate::tls::wrap_tls;
use crate::BridgeError;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_TRAILER_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub host: String,
    /// Path plus query, always starting with `/`.
    pub path: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct HttpLimits {
    pub max_body_bytes: usize,
    pub deadline: Deadline,
}

impl HttpLimits {
    pub fn new(max_body_bytes: usize, timeout_ms: u64) -> Self {
        Self {
            max_body_bytes,
            deadline: Deadline::after(timeout_ms),
        }
    }

    pub fn from_deadline(max_body_bytes: usize, deadline: Deadline) -> Self {
        Self {
            max_body_bytes,
            deadline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Strict URL preflight performed **before** any proxy/TCP/TLS work.
pub fn validate_https_url(url: &str) -> Result<UrlParts, String> {
    if url.is_empty() || url.len() > 8192 {
        return Err("URL 长度非法".to_string());
    }
    if url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\t')
    {
        return Err("URL 含控制字符或空白".to_string());
    }
    if url.contains('#') {
        return Err("URL 禁止 fragment".to_string());
    }
    let lower = url.to_ascii_lowercase();
    lower
        .strip_prefix("https://")
        .ok_or_else(|| "仅允许 https:// URL".to_string())?;
    let original_rest = &url[8..];

    let authority_end = original_rest
        .find(['/', '?'])
        .unwrap_or(original_rest.len());
    let authority = &original_rest[..authority_end];
    if authority.is_empty() {
        return Err("URL 缺少 host".to_string());
    }
    if authority.contains('@') {
        return Err("URL 禁止 userinfo@".to_string());
    }
    if authority.starts_with('[') {
        return Err("URL 禁止 IPv6 字面量".to_string());
    }
    if authority.matches(':').count() > 1 {
        return Err("URL host 非法".to_string());
    }
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) => {
            if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
                return Err("URL 端口非法".to_string());
            }
            let port: u16 = port_text
                .parse()
                .map_err(|_| "URL 端口非法".to_string())?;
            if port != 443 {
                return Err("仅允许 443 端口".to_string());
            }
            (host, port)
        }
        None => (authority, 443),
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    validate_public_host(&host)?;

    let path = &original_rest[authority_end..];
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        return Err("URL path 非法".to_string());
    };
    if path
        .bytes()
        .any(|byte| byte.is_ascii_control() || matches!(byte, b'"' | b'<' | b'>' | b'\\'))
    {
        return Err("URL path 含非法字符".to_string());
    }
    Ok(UrlParts { host, path, port })
}

fn validate_public_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("URL host 长度非法".to_string());
    }
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return Err("URL host 含非法字符（禁止 IPv6/IDN 字面量）".to_string());
    }
    if host.contains(':') {
        return Err("URL 禁止 IPv6 字面量".to_string());
    }
    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err("URL 禁止本地/内网主机".to_string());
    }
    // Reject every numeric address spelling before DNS: dotted decimal,
    // decimal integer, hex (`0x...`), octal-looking (`0177.0.0.1`) and
    // hex-dotted notations.
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err("URL 禁止 IP 字面量".to_string());
    }
    if host.starts_with("0x") || host.contains(".0x") || host.starts_with("0X") {
        return Err("URL 禁止十六进制 IP 字面量".to_string());
    }
    if host.split('.').any(|label| label.is_empty()) {
        return Err("URL host 标签非法".to_string());
    }
    if host
        .split('.')
        .any(|label| label.starts_with('-') || label.ends_with('-'))
    {
        return Err("URL host 标签非法".to_string());
    }
    // A host consisting solely of hex characters and digits is treated as a
    // numeric address notation (defence in depth against resolver quirks).
    if host
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b'.')
        && host.bytes().any(|byte| byte.is_ascii_digit())
        && !host.bytes().any(|byte| byte.is_ascii_alphabetic() && !byte.is_ascii_hexdigit())
        && host
            .bytes()
            .any(|byte| byte.is_ascii_alphabetic())
        && host
            .split('.')
            .all(|label| label.len() <= 8)
    {
        return Err("URL 禁止数字/十六进制 IP 字面量".to_string());
    }
    Ok(())
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_line: usize,
    line: &mut Vec<u8>,
) -> Result<usize, BridgeError> {
    line.clear();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| BridgeError::Http(format!("读取 HTTP 帧失败: {err}")))?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(0);
            }
            return Err(BridgeError::Http("HTTP 帧提前 EOF".to_string()));
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            if line.len() + position + 1 > max_line {
                return Err(BridgeError::Http("HTTP 头部行超过上限".to_string()));
            }
            line.extend_from_slice(&available[..=position]);
            let consumed = position + 1;
            reader.consume(consumed);
            return Ok(line.len());
        }
        if line.len() + available.len() > max_line {
            return Err(BridgeError::Http("HTTP 头部行超过上限".to_string()));
        }
        let consumed = available.len();
        line.extend_from_slice(available);
        reader.consume(consumed);
    }
}

fn trim_crlf(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    &line[..end]
}

fn parse_response_head<R: BufRead>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>, BodyFraming), BridgeError> {
    let mut total = 0usize;
    let mut line = Vec::new();
    let read = read_line_bounded(reader, MAX_HEADER_LINE_BYTES, &mut line)?;
    if read == 0 {
        return Err(BridgeError::Http("HTTP 响应为空".to_string()));
    }
    total += read;
    let status_line = String::from_utf8_lossy(trim_crlf(&line)).to_string();
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(BridgeError::Http("HTTP 状态行版本非法".to_string()));
    }
    let status: u16 = status_parts
        .next()
        .ok_or_else(|| BridgeError::Http("HTTP 状态行缺少状态码".to_string()))?
        .parse()
        .map_err(|_| BridgeError::Http("HTTP 状态码非法".to_string()))?;

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let read = read_line_bounded(reader, MAX_HEADER_LINE_BYTES, &mut line)?;
        if read == 0 {
            return Err(BridgeError::Http("HTTP 头部提前 EOF".to_string()));
        }
        total += read;
        if total > MAX_HEADER_BYTES {
            return Err(BridgeError::Http("HTTP 头部超过 16 KiB".to_string()));
        }
        let text = trim_crlf(&line);
        if text.is_empty() {
            break;
        }
        if text.starts_with(b" ") || text.starts_with(b"\t") {
            return Err(BridgeError::Http("HTTP 禁止折行头部".to_string()));
        }
        let text = std::str::from_utf8(text)
            .map_err(|_| BridgeError::Http("HTTP 头部不是 UTF-8".to_string()))?;
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| BridgeError::Http("HTTP 头部缺少冒号".to_string()))?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(BridgeError::Http("HTTP 头部名称为空".to_string()));
        }
        headers.push((name, value.trim().to_string()));
    }

    if (300..=399).contains(&status) {
        return Err(BridgeError::Http(format!(
            "HTTP {status} 重定向已按 fail-closed 拒绝"
        )));
    }

    let mut content_lengths: Vec<u64> = Vec::new();
    let mut transfer_encodings: Vec<String> = Vec::new();
    for (name, value) in &headers {
        match name.as_str() {
            "content-encoding" => {
                if !value.is_empty() && !value.eq_ignore_ascii_case("identity") {
                    return Err(BridgeError::Http(format!(
                        "拒绝压缩响应 Content-Encoding: {value}"
                    )));
                }
            }
            "content-length" => {
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| BridgeError::Http("Content-Length 非法".to_string()))?;
                content_lengths.push(parsed);
            }
            "transfer-encoding" => {
                transfer_encodings.push(value.to_ascii_lowercase());
            }
            _ => {}
        }
    }
    if content_lengths.len() > 1 {
        return Err(BridgeError::Http(
            "重复 Content-Length 已按协议歧义拒绝".to_string(),
        ));
    }
    if !content_lengths.is_empty() && !transfer_encodings.is_empty() {
        return Err(BridgeError::Http(
            "Content-Length 与 Transfer-Encoding 同时存在（歧义帧）".to_string(),
        ));
    }
    if !transfer_encodings.is_empty() {
        if transfer_encodings.len() != 1 || transfer_encodings[0] != "chunked" {
            return Err(BridgeError::Http(
                "不支持的 Transfer-Encoding".to_string(),
            ));
        }
        return Ok((status, headers, BodyFraming::Chunked));
    }
    match content_lengths.first().copied() {
        Some(length) => Ok((status, headers, BodyFraming::Length(length))),
        None => Err(BridgeError::Http(
            "响应缺少唯一 Content-Length / chunked 帧".to_string(),
        )),
    }
}

#[derive(Debug)]
enum BodyFraming {
    Length(u64),
    Chunked,
}

fn read_body<R: Read>(
    reader: &mut R,
    framing: BodyFraming,
    max_body_bytes: usize,
) -> Result<Vec<u8>, BridgeError> {
    match framing {
        BodyFraming::Length(length) => {
            if length > max_body_bytes as u64 {
                return Err(BridgeError::Http(format!(
                    "响应体声明 {length} 字节，超过上限 {max_body_bytes}"
                )));
            }
            let mut body = vec![0u8; length as usize];
            let mut read = 0usize;
            while read < body.len() {
                match reader.read(&mut body[read..]) {
                    Ok(0) => {
                        return Err(BridgeError::Http(
                            "响应体在 Content-Length 完成前提前 EOF".to_string(),
                        ))
                    }
                    Ok(n) => read += n,
                    Err(err) => {
                        return Err(BridgeError::Http(format!("读取响应体失败: {err}")))
                    }
                }
            }
            Ok(body)
        }
        BodyFraming::Chunked => read_chunked_body(reader, max_body_bytes),
    }
}

fn read_chunked_body<R: Read>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Vec<u8>, BridgeError> {
    let mut buf_reader = BufReader::new(reader);
    let mut body = Vec::new();
    let mut line = Vec::new();
    let mut framing_bytes = 0usize;
    loop {
        let read = read_line_bounded(&mut buf_reader, MAX_CHUNK_LINE_BYTES, &mut line)?;
        if read == 0 {
            return Err(BridgeError::Http("chunk 尺寸行提前 EOF".to_string()));
        }
        framing_bytes = framing_bytes.saturating_add(read);
        if framing_bytes > MAX_HEADER_BYTES {
            return Err(BridgeError::Http("chunk 头部累计超过上限".to_string()));
        }
        let text = std::str::from_utf8(trim_crlf(&line))
            .map_err(|_| BridgeError::Http("chunk 尺寸不是 ASCII".to_string()))?;
        let size_text = text.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() || size_text.len() > 16 {
            return Err(BridgeError::Http("chunk 尺寸非法".to_string()));
        }
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| BridgeError::Http("chunk 尺寸非法".to_string()))?;
        if size == 0 {
            // Trailers: bounded, each line terminated, blank line required.
            let mut trailer_bytes = 0usize;
            loop {
                let read = read_line_bounded(
                    &mut buf_reader,
                    MAX_HEADER_LINE_BYTES,
                    &mut line,
                )?;
                if read == 0 {
                    return Err(BridgeError::Http(
                        "chunked trailer 提前 EOF".to_string(),
                    ));
                }
                trailer_bytes = trailer_bytes.saturating_add(read);
                if trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(BridgeError::Http("chunked trailer 超过上限".to_string()));
                }
                if trim_crlf(&line).is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len() as u64 + size > max_body_bytes as u64 {
            return Err(BridgeError::Http(format!(
                "chunked 响应体超过上限 {max_body_bytes} 字节"
            )));
        }
        let mut chunk = vec![0u8; size as usize];
        let mut read = 0usize;
        while read < chunk.len() {
            match buf_reader.read(&mut chunk[read..]) {
                Ok(0) => {
                    return Err(BridgeError::Http(
                        "chunk 数据在完成前提前 EOF".to_string(),
                    ))
                }
                Ok(n) => read += n,
                Err(err) => {
                    return Err(BridgeError::Http(format!("读取 chunk 失败: {err}")))
                }
            }
        }
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        buf_reader
            .read_exact(&mut crlf)
            .map_err(|_| BridgeError::Http("chunk 数据后缺少 CRLF".to_string()))?;
        if crlf != *b"\r\n" {
            return Err(BridgeError::Http("chunk 数据后 CRLF 非法".to_string()));
        }
    }
}

fn execute(
    proxy: &ProxyEndpoint,
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    limits: HttpLimits,
) -> Result<HttpResponse, BridgeError> {
    proxy.validate_present().map_err(BridgeError::Http)?;
    let parts = validate_https_url(url).map_err(BridgeError::Http)?;
    if limits.deadline.expired() {
        return Err(BridgeError::Http("HTTP 请求截止时间已过".to_string()));
    }

    // # ALLOW_V4_NET: mail_bridge_https_via_proxy
    let stream = connect_via_proxy(proxy, &parts.host, 443, limits.deadline)?;
    let tls = wrap_tls(stream, &parts.host)?;
    let mut reader = BufReader::new(tls);

    let host_header = parts.host.clone();
    let mut request = String::with_capacity(512);
    request.push_str(method);
    request.push(' ');
    request.push_str(&parts.path);
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(&host_header);
    request.push_str("\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
    for (name, value) in extra_headers {
        if value.bytes().any(|byte| byte == b'\r' || byte == b'\n') {
            return Err(BridgeError::Http("请求头含 CRLF".to_string()));
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(body) = body {
        request.push_str("Content-Length: ");
        request.push_str(&body.len().to_string());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    {
        let writer = reader.get_mut();
        writer
            .write_all(request.as_bytes())
            .map_err(|err| BridgeError::Http(format!("写入 HTTP 请求失败: {err}")))?;
        if let Some(body) = body {
            writer
                .write_all(body)
                .map_err(|err| BridgeError::Http(format!("写入 HTTP 请求体失败: {err}")))?;
        }
        writer
            .flush()
            .map_err(|err| BridgeError::Http(format!("刷新 HTTP 请求失败: {err}")))?;
    }

    let (status, headers, framing) = parse_response_head(&mut reader)?;
    let body = read_body(&mut reader, framing, limits.max_body_bytes)?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

pub fn get(
    proxy: &ProxyEndpoint,
    url: &str,
    extra_headers: &[(&str, &str)],
    limits: HttpLimits,
) -> Result<HttpResponse, BridgeError> {
    execute(proxy, "GET", url, extra_headers, None, limits)
}

pub fn post_form(
    proxy: &ProxyEndpoint,
    url: &str,
    fields: &[(&str, &str)],
    limits: HttpLimits,
) -> Result<HttpResponse, BridgeError> {
    let body = encode_form(fields);
    execute(
        proxy,
        "POST",
        url,
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(body.as_bytes()),
        limits,
    )
}

pub fn encode_form(fields: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode(key));
        out.push('=');
        out.push_str(&percent_encode(value));
    }
    out
}

pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", byte));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn framed(head: &str, body: &[u8]) -> Vec<u8> {
        let mut out = head.as_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn preflight_rejects_ip_literals_and_local_hosts() {
        for url in [
            "https://127.0.0.1/a",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/a",
            "https://[::1]/a",
            "https://[::ffff:127.0.0.1]/a",
            "https://0x7f000001/a",
            "https://0177.0.0.1/a",
            "https://2130706433/a",
            "https://localhost/a",
            "https://foo.localhost/a",
            "https://printer.local/a",
            "https://metadata.internal/a",
        ] {
            assert!(validate_https_url(url).is_err(), "should reject {url}");
        }
        for url in [
            "https://example.com/a",
            "https://cdn.example.com:443/img.png?x=1",
        ] {
            assert!(validate_https_url(url).is_ok(), "should accept {url}");
        }
    }

    #[test]
    fn preflight_rejects_non_443_userinfo_and_control() {
        assert!(validate_https_url("https://example.com:8443/a").is_err());
        assert!(validate_https_url("https://user@example.com/a").is_err());
        assert!(validate_https_url("https://example.com/a\r\nX: y").is_err());
        assert!(validate_https_url("http://example.com/a").is_err());
        assert!(validate_https_url("https://example.com/a#frag").is_err());
    }

    #[test]
    fn header_limit_is_16_kib() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec();
        raw.extend(std::iter::repeat(b'X').take(17 * 1024));
        raw.extend_from_slice(b"\r\n\r\n");
        let mut reader = BufReader::new(Cursor::new(raw));
        let err = parse_response_head(&mut reader).unwrap_err();
        assert!(matches!(err, BridgeError::Http(_)));
    }

    #[test]
    fn redirects_and_compression_fail_closed() {
        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
            b"",
        )));
        assert!(parse_response_head(&mut reader).is_err());

        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\n",
            b"abc",
        )));
        assert!(parse_response_head(&mut reader).is_err());
    }

    #[test]
    fn ambiguous_framing_is_rejected() {
        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"abc",
        )));
        assert!(parse_response_head(&mut reader).is_err());

        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            b"abcd",
        )));
        assert!(parse_response_head(&mut reader).is_err());
    }

    #[test]
    fn duplicate_equal_content_length_is_rejected_before_body_read() {
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
        let mut reader = BufReader::new(OneByte(Cursor::new(framed(head, b"hello"))));
        let err = parse_response_head(&mut reader).unwrap_err();
        assert!(matches!(err, BridgeError::Http(message) if message.contains("重复 Content-Length")));
        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining).unwrap();
        assert_eq!(remaining, b"hello", "解析响应头阶段不得读取响应体");
    }

    struct OneByte<R>(R);

    impl<R: Read> Read for OneByte<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.0.read(&mut buf[..1])
        }
    }

    #[test]
    fn chunked_body_handles_fragmentation_and_coalescing() {
        let raw = framed(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n",
        );
        let mut reader = BufReader::new(Cursor::new(raw));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        let body = read_body(&mut reader, framing, 1024).unwrap();
        assert_eq!(body, b"abcdefg");
    }

    #[test]
    fn truncated_chunked_and_content_length_are_rejected() {
        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"5\r\nabc",
        )));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        assert!(read_body(&mut reader, framing, 1024).is_err());

        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            b"abc",
        )));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        assert!(read_body(&mut reader, framing, 1024).is_err());
    }

    #[test]
    fn body_cap_is_incremental_and_exact() {
        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n",
        )));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        assert!(read_body(&mut reader, framing, 3).is_err());
    }

    #[test]
    fn oversized_content_length_is_rejected_before_allocation() {
        let mut reader = BufReader::new(Cursor::new(framed(
            "HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n",
            b"",
        )));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        assert!(read_body(&mut reader, framing, 2 * 1024 * 1024).is_err());
    }

    #[test]
    fn two_mib_boundary_is_exact() {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            2 * 1024 * 1024
        );
        let mut wire = head.into_bytes();
        wire.extend_from_slice(&vec![b'a'; 2 * 1024 * 1024]);
        let mut reader = BufReader::new(Cursor::new(wire));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        let decoded = read_body(&mut reader, framing, 2 * 1024 * 1024).unwrap();
        assert_eq!(decoded.len(), 2 * 1024 * 1024);

        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            2 * 1024 * 1024 + 1
        )
        .into_bytes();
        wire.extend(std::iter::repeat(b'a').take(2 * 1024 * 1024 + 1));
        let mut reader = BufReader::new(Cursor::new(wire));
        let (_, _, framing) = parse_response_head(&mut reader).unwrap();
        assert!(read_body(&mut reader, framing, 2 * 1024 * 1024).is_err());
    }

    #[test]
    fn one_byte_tcp_reads_still_parse_strict_headers_and_chunks() {
        let wire = framed(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n",
        );
        let mut reader = BufReader::new(OneByte(Cursor::new(wire)));
        let (status, _, framing) = parse_response_head(&mut reader).unwrap();
        assert_eq!(status, 200);
        let body = read_body(&mut reader, framing, 1024).unwrap();
        assert_eq!(body, b"abcdefg");
    }

    #[test]
    fn form_encoding_is_strict() {
        assert_eq!(
            encode_form(&[("client_id", "a b"), ("scope", "x/y")]),
            "client_id=a%20b&scope=x%2Fy"
        );
    }
}
