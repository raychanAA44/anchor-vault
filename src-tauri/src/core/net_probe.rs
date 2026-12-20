//! Wave R4-4 · 独立 IP 健康探测沙盒（同步 `TcpStream` + `native-tls 0.2`，零重型依赖）。
//!
//! 安全边界：
//! * 默认关闭（`enabled = false`），锁屏立即停用；
//! * 唯一出网口 `connect_probe_stream` 严格挂牌 `net_probe_https_connect`；
//! * 强制 `https://` + 严格反 SSRF（拒绝私网/回环/链路本地/未指定/CGNAT/IPv4-mapped/`localhost`/`.local`/`.internal`）；
//! * 禁止跟随 3xx 重定向，响应流式读取硬上限 `<= 64 KiB`；
//! * 构造的 HTTP 请求头严禁携带 `Cookie`、`Authorization` 或任何 `X-Vault-*` 金库标识。

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use native_tls::{TlsConnector, TlsStream};

use crate::ipc::{IpcError, NetProbeRunResponse, NetProbeStatusDto};

pub const MAX_PROBE_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicHttpsUrl {
    pub normalized_url: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Default)]
struct NetProbeState {
    enabled: bool,
    last_probe_at_ms: Option<i64>,
    last_status_code: Option<u16>,
}

/// 全局独立 IP 健康探测沙盒管理器（默认关闭）。
pub struct NetProbeManager {
    state: Mutex<NetProbeState>,
}

impl NetProbeManager {
    fn new() -> Self {
        Self {
            state: Mutex::new(NetProbeState::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .enabled
    }

    pub fn set_enabled(&self, enabled: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.enabled = enabled;
    }

    pub fn stop(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.enabled = false;
    }

    pub fn record_probe(&self, probed_at_ms: i64, status_code: u16) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.last_probe_at_ms = Some(probed_at_ms);
        guard.last_status_code = Some(status_code);
    }

    pub fn status(&self, vault_locked: bool) -> NetProbeStatusDto {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        NetProbeStatusDto {
            enabled: if vault_locked { false } else { guard.enabled },
            vault_locked,
            last_probe_at_ms: if vault_locked {
                None
            } else {
                guard.last_probe_at_ms
            },
            last_status_code: if vault_locked {
                None
            } else {
                guard.last_status_code
            },
        }
    }
}

pub fn global_net_probe_manager() -> &'static NetProbeManager {
    static INSTANCE: OnceLock<NetProbeManager> = OnceLock::new();
    INSTANCE.get_or_init(NetProbeManager::new)
}

/// 严格反 SSRF：判断 IPv4 / IPv6 地址是否属于禁止出网的内部/保留/环回/链路本地段。
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Benchmark 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0b1111_1110) == 18)
        // IETF Protocol Assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Reserved 240.0.0.0/4
        || o[0] >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (s[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (s[0] & 0xffc0) == 0xfe80
        // Site-local deprecated fec0::/10
        || (s[0] & 0xffc0) == 0xfec0
        // Documentation 2001:db8::/32
        || (s[0] == 0x2001 && s[1] == 0x0db8)
}

fn is_forbidden_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".localdomain")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_forbidden_ip(ip);
    }
    false
}

/// 严格校验并解析公网 HTTPS URL（拒绝非 `https://`、userinfo `@`、控制字符、私网/环回/链路本地主机）。
pub fn validate_public_https_url(raw_url: &str) -> Result<ParsedPublicHttpsUrl, IpcError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(IpcError::validation_failed(
            "探测 URL 不能为空且长度不得超过 1024 字节",
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(IpcError::validation_failed("探测 URL 包含非法空白或控制字符"));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| IpcError::validation_failed("仅允许 https:// 协议目标"))?;

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(IpcError::validation_failed(
            "探测 URL 主机段无效或包含禁止的认证信息",
        ));
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| IpcError::validation_failed("IPv6 主机格式无效"))?;
        let inner = &authority[1..close];
        let after = &authority[close + 1..];
        let port = if after.is_empty() {
            443u16
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| IpcError::validation_failed("探测 URL 端口无效"))?
        } else {
            return Err(IpcError::validation_failed("IPv6 主机端口格式无效"));
        };
        (inner.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| IpcError::validation_failed("探测 URL 端口无效"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443u16)
    };

    if is_forbidden_hostname(&host) {
        return Err(IpcError::validation_failed(
            "SSRF 防护已拦截私网/环回/链路本地或保留域名",
        ));
    }

    let normalized_url = if port == 443 {
        format!("https://{host}{path_and_query}")
    } else {
        format!("https://{host}:{port}{path_and_query}")
    };

    Ok(ParsedPublicHttpsUrl {
        normalized_url,
        host,
        port,
        path_and_query,
    })
}

/// 解析目标域名并逐一执行反 SSRF IP 校验；任何解析结果命中内网/保留段即整体拒绝。
pub fn resolve_public_socket_addrs(
    parsed: &ParsedPublicHttpsUrl,
) -> Result<Vec<SocketAddr>, IpcError> {
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(IpcError::validation_failed(
                "SSRF 防护已拦截私网/环回/链路本地 IP",
            ));
        }
        return Ok(vec![SocketAddr::new(ip, parsed.port)]);
    }

    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|err| IpcError::storage(format!("探测目标域名解析失败: {err}")))?
        .collect();
    if addrs.is_empty() {
        return Err(IpcError::storage("探测目标未解析到任何 IP 地址"));
    }
    for addr in &addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(IpcError::validation_failed(format!(
                "SSRF 防护已拦截解析出的内部地址: {}",
                addr.ip()
            )));
        }
    }
    Ok(addrs)
}

/// 构造零 Cookie、零 Authorization、零金库标识的最小 HTTP/1.1 GET 探测请求。
pub fn build_probe_http_request(parsed: &ParsedPublicHttpsUrl) -> String {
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
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: AnchorVault-NetProbe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, host_header
    )
}

/// 唯一独立 IP 健康探测出网连接出口（同步 `TcpStream` + `native-tls`，零重依赖）。
fn connect_probe_stream(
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
        // # ALLOW_V4_NET: net_probe_https_connect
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
            "HTTPS 探测 TCP 连接失败: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    })?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|err| IpcError::storage(format!("设置探测读超时失败: {err}")))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|err| IpcError::storage(format!("设置探测写超时失败: {err}")))?;

    let connector = TlsConnector::new()
        .map_err(|err| IpcError::storage(format!("初始化探测 TLS 失败: {err}")))?;
    let tls_stream = connector
        .connect(&parsed.host, tcp)
        .map_err(|err| IpcError::storage(format!("探测 TLS 握手失败: {err}")))?;

    Ok((addr, tls_stream))
}

/// 读取流式 HTTP 响应并解析状态码（禁止跟随 3xx 重定向，严格限制读取上限 `<= 64 KiB`）。
pub fn read_bounded_http_status<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(u16, usize), IpcError> {
    let mut total_bytes = 0usize;
    let mut header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    loop {
        let remaining = max_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            break;
        }
        let to_read = chunk.len().min(remaining);
        let n = match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) => {
                return Err(IpcError::storage(format!("读取探测响应失败: {err}")));
            }
        };
        total_bytes += n;
        if header_buf.len() < 4096 {
            let take = n.min(4096 - header_buf.len());
            header_buf.extend_from_slice(&chunk[..take]);
        }
        // 只在拿齐响应首行并读完有限包体后终止，不跟随任何 Location 重定向
        if total_bytes >= max_bytes {
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf);
    let first_line = header_str
        .lines()
        .next()
        .ok_or_else(|| IpcError::storage("探测响应缺少 HTTP 状态行"))?;
    let status_code = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| IpcError::storage(format!("无效 HTTP 状态行: {first_line}")))?;

    Ok((status_code, total_bytes))
}

/// 执行单次受控公网 HTTPS 健康探测（不跟随重定向、零 Cookie/金库指纹、`<= 64 KiB`）。
pub fn run_public_https_probe(
    raw_url: &str,
    timeout_ms: Option<u64>,
    now_ms: i64,
) -> Result<NetProbeRunResponse, IpcError> {
    let parsed = validate_public_https_url(raw_url)?;
    let clamped_ms = timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    let timeout = Duration::from_millis(clamped_ms);

    let started = Instant::now();
    let (addr, mut stream) = connect_probe_stream(&parsed, timeout)?;
    let req = build_probe_http_request(&parsed);
    stream
        .write_all(req.as_bytes())
        .map_err(|err| IpcError::storage(format!("发送 HTTPS 探测请求失败: {err}")))?;
    stream
        .flush()
        .map_err(|err| IpcError::storage(format!("刷新 HTTPS 探测请求失败: {err}")))?;

    let (status_code, bytes_read) = read_bounded_http_status(&mut stream, MAX_PROBE_RESPONSE_BYTES)?;
    let latency_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

    Ok(NetProbeRunResponse {
        url: parsed.normalized_url,
        resolved_ip: addr.ip().to_string(),
        status_code,
        latency_ms,
        bytes_read,
        tls_protocol: "native-tls/0.2".to_string(),
        probed_at_ms: now_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn anti_ssrf_blocks_all_private_loopback_link_local_and_non_https_targets() {
        let blocked = [
            "http://example.com/health",
            "ftp://example.com/file",
            "file:///etc/passwd",
            "https://127.0.0.1/health",
            "https://127.0.0.1:8443/health",
            "https://[::1]/health",
            "https://[::ffff:127.0.0.1]/health",
            "https://10.0.0.1/status",
            "https://172.16.0.1/status",
            "https://192.168.1.1/status",
            "https://169.254.169.254/latest/meta-data/",
            "https://0.0.0.0/status",
            "https://100.64.0.1/status",
            "https://localhost/health",
            "https://sub.localhost/health",
            "https://printer.local/health",
            "https://metadata.internal/health",
            "https://user:pass@example.com/health",
        ];

        for target in blocked {
            let res = validate_public_https_url(target);
            assert!(
                res.is_err(),
                "expected anti-SSRF to reject {target}, got {res:?}"
            );
        }

        // Direct IP check for ::1, 169.254.169.254, 172.16.0.1, 10.0.0.1, 192.168.1.1, 0.0.0.0
        for ip_str in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected forbidden IP: {ip_str}");
        }
    }

    #[test]
    fn probe_request_contains_zero_cookies_auth_or_vault_headers() {
        let parsed = validate_public_https_url("https://example.com/health?v=1").unwrap();
        let req = build_probe_http_request(&parsed);
        let lower = req.to_ascii_lowercase();
        assert!(req.starts_with("GET /health?v=1 HTTP/1.1\r\n"));
        assert!(!lower.contains("cookie:"));
        assert!(!lower.contains("authorization:"));
        assert!(!lower.contains("x-vault"));
    }

    #[test]
    fn bounded_http_reader_caps_at_64kib_and_does_not_follow_3xx_redirects() {
        let mut payload = b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secret\r\n\r\n".to_vec();
        payload.extend(vec![b'a'; 128 * 1024]);
        let mut cursor = Cursor::new(payload);
        let (status, bytes_read) =
            read_bounded_http_status(&mut cursor, MAX_PROBE_RESPONSE_BYTES).unwrap();
        assert_eq!(status, 302);
        assert_eq!(bytes_read, MAX_PROBE_RESPONSE_BYTES);
    }

    #[test]
    fn manager_defaults_disabled_and_stop_resets_on_lock() {
        let mgr = NetProbeManager::new();
        assert!(!mgr.is_enabled());
        assert!(!mgr.status(false).enabled);

        mgr.set_enabled(true);
        assert!(mgr.is_enabled());
        assert!(mgr.status(false).enabled);
        assert!(!mgr.status(true).enabled);

        mgr.stop();
        assert!(!mgr.is_enabled());
    }
}
