//! Wave R4-4 · 内向受控 Search MCP 客户端（默认关闭、只读查询、Airlock 强制脱敏与反 SSRF）。
//!
//! 安全边界：
//! * 默认关闭（`enabled = false`），锁屏立即停用；
//! * 唯一出网口 `connect_search_stream` 严格挂牌 `inward_search_mcp_https`；
//! * 复用 `core::net_probe` 的严格 HTTPS + 反 SSRF + 零重依赖同步 `TcpStream` + `native-tls 0.2`；
//! * 所有出站 query 强制在出网前经 `local_engine::airlock::sanitize_outbound`（含 `active_mail_otps`）过闸，
//!   若命中任何金库密料或活跃验证码则 **Fail-Closed 拒绝出网**；
//! * 禁止跟随 3xx 重定向，响应体上限 `<= 128 KiB`，零 Cookie/Authorization/金库标识。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use native_tls::{TlsConnector, TlsStream};
use serde_json::Value;

use crate::local_engine::airlock;
use crate::core::net_probe::{
    is_forbidden_ip, resolve_public_socket_addrs, validate_public_https_url, ParsedPublicHttpsUrl,
};
use crate::ipc::{InwardSearchHitDto, InwardSearchQueryResponse, InwardSearchStatusDto, IpcError};

pub const DEFAULT_INWARD_SEARCH_ENDPOINT: &str = "https://api.duckduckgo.com/";
pub const MAX_SEARCH_RESPONSE_BYTES: usize = 128 * 1024;
const SEARCH_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug)]
struct InwardSearchState {
    enabled: bool,
    endpoint_url: String,
    last_query_at_ms: Option<i64>,
}

impl Default for InwardSearchState {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_url: DEFAULT_INWARD_SEARCH_ENDPOINT.to_string(),
            last_query_at_ms: None,
        }
    }
}

/// 全局内向受控 Search MCP 管理器（默认关闭）。
pub struct InwardSearchManager {
    state: Mutex<InwardSearchState>,
}

impl InwardSearchManager {
    fn new() -> Self {
        Self {
            state: Mutex::new(InwardSearchState::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .enabled
    }

    pub fn endpoint_url(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .endpoint_url
            .clone()
    }

    pub fn set_enabled(&self, enabled: bool, endpoint_url: Option<&str>) -> Result<(), IpcError> {
        let validated_endpoint = match endpoint_url {
            Some(raw) if !raw.trim().is_empty() => Some(validate_public_https_url(raw)?.normalized_url),
            _ => None,
        };
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ep) = validated_endpoint {
            guard.endpoint_url = ep;
        }
        guard.enabled = enabled;
        Ok(())
    }

    pub fn stop(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.enabled = false;
    }

    pub fn record_query(&self, queried_at_ms: i64) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.last_query_at_ms = Some(queried_at_ms);
    }

    pub fn status(&self, vault_locked: bool) -> InwardSearchStatusDto {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        InwardSearchStatusDto {
            enabled: if vault_locked { false } else { guard.enabled },
            vault_locked,
            endpoint_url: guard.endpoint_url.clone(),
            last_query_at_ms: if vault_locked {
                None
            } else {
                guard.last_query_at_ms
            },
        }
    }
}

pub fn global_inward_search_manager() -> &'static InwardSearchManager {
    static INSTANCE: OnceLock<InwardSearchManager> = OnceLock::new();
    INSTANCE.get_or_init(InwardSearchManager::new)
}

/// 强制经 `airlock::sanitize_outbound`（含 `active_mail_otps`）对查询词过闸；命中密料立即 Fail-Closed。
pub fn sanitize_and_validate_search_query<S: AsRef<str>>(
    raw_query: &str,
    active_mail_otps: &[S],
) -> Result<String, IpcError> {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(IpcError::validation_failed(
            "搜索查询不能为空且长度不得超过 512 字节",
        ));
    }

    let sanitized = airlock::sanitize_outbound(trimmed, active_mail_otps, &[] as &[&str]);
    if sanitized.blocked_otp || sanitized.redacted_count > 0 {
        return Err(IpcError::validation_failed(format!(
            "AIRLOCK_BLOCKED: 出站查询命中敏感密料或活跃验证码（{} 处），已 Fail-Closed 拒绝出网",
            sanitized.redacted_count
        )));
    }

    Ok(sanitized.sanitized_text)
}

fn percent_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// 构造只读 HTTPS 搜索请求（零 Cookie、零 Authorization、零金库标识）。
pub fn build_search_http_request(parsed: &ParsedPublicHttpsUrl, sanitized_query: &str) -> String {
    let encoded_q = percent_encode_query_component(sanitized_query);
    let separator = if parsed.path_and_query.contains('?') {
        "&"
    } else {
        "?"
    };
    let full_path = format!(
        "{}{}q={}&format=json&no_redirect=1&no_html=1",
        parsed.path_and_query, separator, encoded_q
    );
    let host_header = if parsed.port == 443 {
        if parsed.host.contains(':') {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        }
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: AnchorVault-InwardSearch/1.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        full_path, host_header
    )
}

/// 唯一内向受控 Search MCP 出网连接出口（同步 `TcpStream` + `native-tls`）。
fn connect_search_stream(
    parsed: &ParsedPublicHttpsUrl,
    timeout: Duration,
) -> Result<(SocketAddr, TlsStream<TcpStream>), IpcError> {
    let addrs = resolve_public_socket_addrs(parsed)?;
    let mut last_err = None;
    let mut connected: Option<(SocketAddr, TcpStream)> = None;

    for addr in addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(IpcError::validation_failed(
                "SSRF 防护已拦截内部 IP 连接尝试",
            ));
        }
        // # ALLOW_V4_NET: inward_search_mcp_https
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                connected = Some((addr, stream));
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }

    let (addr, tcp) = connected.ok_or_else(|| {
        IpcError::storage(format!(
            "Search MCP TCP 连接失败: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    })?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|err| IpcError::storage(format!("设置 Search MCP 读超时失败: {err}")))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|err| IpcError::storage(format!("设置 Search MCP 写超时失败: {err}")))?;

    let connector = TlsConnector::new()
        .map_err(|err| IpcError::storage(format!("初始化 Search MCP TLS 失败: {err}")))?;
    let tls_stream = connector
        .connect(&parsed.host, tcp)
        .map_err(|err| IpcError::storage(format!("Search MCP TLS 握手失败: {err}")))?;

    Ok((addr, tls_stream))
}

fn read_bounded_http_response<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), IpcError> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let to_read = chunk.len().min(remaining);
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) => {
                return Err(IpcError::storage(format!("读取 Search MCP 响应失败: {err}")));
            }
        }
    }

    let raw_str = String::from_utf8_lossy(&buf);
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IpcError::storage("Search MCP 响应缺少 HTTP 头分隔符"))?;
    let header_text = &raw_str[..header_end];
    let first_line = header_text
        .lines()
        .next()
        .ok_or_else(|| IpcError::storage("Search MCP 响应缺少 HTTP 状态行"))?;
    let status_code = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| IpcError::storage(format!("无效 HTTP 状态行: {first_line}")))?;

    if (300..400).contains(&status_code) {
        return Err(IpcError::validation_failed(format!(
            "Search MCP 禁止跟随 HTTP {status_code} 重定向"
        )));
    }

    Ok((status_code, buf[header_end + 4..].to_vec()))
}

fn parse_search_hits(body: &[u8], limit: usize) -> Vec<InwardSearchHitDto> {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let mut hits = Vec::new();

    if let (Some(heading), Some(abstract_text)) = (
        val.get("Heading").and_then(Value::as_str),
        val.get("AbstractText").and_then(Value::as_str),
    ) {
        if !abstract_text.trim().is_empty() {
            hits.push(InwardSearchHitDto {
                title: heading.to_string(),
                url: val
                    .get("AbstractURL")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                snippet: abstract_text.to_string(),
            });
        }
    }

    if let Some(arr) = val
        .get("RelatedTopics")
        .or_else(|| val.get("results"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if hits.len() >= limit {
                break;
            }
            if let (Some(text), Some(url)) = (
                item.get("Text")
                    .or_else(|| item.get("title"))
                    .and_then(Value::as_str),
                item.get("FirstURL")
                    .or_else(|| item.get("url"))
                    .and_then(Value::as_str),
            ) {
                hits.push(InwardSearchHitDto {
                    title: text.chars().take(120).collect(),
                    url: url.to_string(),
                    snippet: item
                        .get("snippet")
                        .and_then(Value::as_str)
                        .unwrap_or(text)
                        .to_string(),
                });
            }
        }
    }

    hits.truncate(limit);
    hits
}

/// 执行内向受控 Search MCP 只读查询（已通过 Airlock 脱敏与 SSRF 校验）。
pub fn execute_inward_search(
    endpoint_url: &str,
    sanitized_query: &str,
    limit: u32,
    now_ms: i64,
) -> Result<InwardSearchQueryResponse, IpcError> {
    let parsed = validate_public_https_url(endpoint_url)?;
    let (_addr, mut stream) = connect_search_stream(&parsed, SEARCH_TIMEOUT)?;
    let req = build_search_http_request(&parsed, sanitized_query);
    stream
        .write_all(req.as_bytes())
        .map_err(|err| IpcError::storage(format!("发送 Search MCP 请求失败: {err}")))?;
    stream
        .flush()
        .map_err(|err| IpcError::storage(format!("刷新 Search MCP 请求失败: {err}")))?;

    let (status_code, body) = read_bounded_http_response(&mut stream, MAX_SEARCH_RESPONSE_BYTES)?;
    let hits = parse_search_hits(&body, limit.clamp(1, 20) as usize);

    Ok(InwardSearchQueryResponse {
        endpoint_url: parsed.normalized_url,
        sanitized_query: sanitized_query.to_string(),
        redacted_count: 0,
        status_code,
        hits,
        queried_at_ms: now_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn airlock_blocks_active_mail_otp_and_vault_secrets_before_outbound() {
        let active_otps = vec!["849201".to_string()];

        let otp_err = sanitize_and_validate_search_query("login code 849201 docs", &active_otps)
            .unwrap_err();
        assert_eq!(otp_err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert!(otp_err.message.contains("AIRLOCK_BLOCKED"));

        let pwd_err =
            sanitize_and_validate_search_query("password=mySuperSecret123", &active_otps)
                .unwrap_err();
        assert_eq!(pwd_err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert!(pwd_err.message.contains("AIRLOCK_BLOCKED"));

        let clean = sanitize_and_validate_search_query("rust native-tls docs", &active_otps)
            .expect("benign query should pass airlock");
        assert_eq!(clean, "rust native-tls docs");
    }

    #[test]
    fn search_request_contains_zero_cookies_auth_or_vault_identifiers() {
        let parsed = validate_public_https_url(DEFAULT_INWARD_SEARCH_ENDPOINT).unwrap();
        let req = build_search_http_request(&parsed, "tauri v2 security");
        let lower = req.to_ascii_lowercase();
        assert!(req.contains("q=tauri%20v2%20security"));
        assert!(!lower.contains("cookie:"));
        assert!(!lower.contains("authorization:"));
        assert!(!lower.contains("x-vault"));
    }

    #[test]
    fn search_response_rejects_3xx_redirects_and_bounds_body() {
        let redirect = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://127.0.0.1/\r\n\r\n";
        let mut cursor = Cursor::new(redirect.to_vec());
        let err = read_bounded_http_response(&mut cursor, MAX_SEARCH_RESPONSE_BYTES).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
    }

    #[test]
    fn inward_search_manager_defaults_disabled_and_rejects_ssrf_endpoint() {
        let mgr = InwardSearchManager::new();
        assert!(!mgr.is_enabled());
        assert!(mgr.set_enabled(true, Some("https://127.0.0.1/search")).is_err());
        assert!(mgr.set_enabled(true, Some("http://example.com/search")).is_err());

        mgr.set_enabled(true, None).unwrap();
        assert!(mgr.is_enabled());
        assert!(!mgr.status(true).enabled);

        mgr.stop();
        assert!(!mgr.is_enabled());
    }
}
