//! Self-contained RFC 1928 SOCKS5 connector with absolute deadlines.
//!
//! Hard constraints:
//! * `CONNECT` always uses `ATYP = 0x03 (DOMAINNAME)`; the target hostname is
//!   resolved by the proxy, never locally;
//! * non-Proton loopback targets are rejected without a proxy;
//! * only SOCKS5 (`0x05`) and optional RFC 1929 username/password auth;
//! * every connect/read/write is bounded by one shared absolute `Instant`.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::protocol::{ProxyEndpoint, SyncChannelParams};
use crate::BridgeError;

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const MIN_POLL_TIMEOUT: Duration = Duration::from_millis(1);

/// Shared absolute deadline. No operation may extend it.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    end: Instant,
}

impl Deadline {
    pub fn after(timeout_ms: u64) -> Self {
        let millis = timeout_ms.max(1);
        Self {
            end: Instant::now() + Duration::from_millis(millis),
        }
    }

    pub fn remaining(&self) -> io::Result<Duration> {
        let now = Instant::now();
        if now >= self.end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "操作超过绝对截止时间",
            ));
        }
        Ok(self.end.saturating_duration_since(now))
    }

    pub fn expired(&self) -> bool {
        Instant::now() >= self.end
    }
}

/// `TcpStream` wrapper that re-applies the remaining budget before every
/// read/write so TLS record handling and HTTP parsing share the same deadline.
pub struct DeadlineStream {
    inner: TcpStream,
    deadline: Deadline,
}

impl DeadlineStream {
    pub fn new(inner: TcpStream, deadline: Deadline) -> Self {
        Self { inner, deadline }
    }

    fn apply_read_timeout(&self) -> io::Result<()> {
        self.inner
            .set_read_timeout(Some(self.deadline.remaining()?.max(MIN_POLL_TIMEOUT)))
    }

    fn apply_write_timeout(&self) -> io::Result<()> {
        self.inner
            .set_write_timeout(Some(self.deadline.remaining()?.max(MIN_POLL_TIMEOUT)))
    }
}

impl std::fmt::Debug for DeadlineStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeadlineStream")
            .field("peer", &self.inner.peer_addr().ok())
            .field("expired", &self.deadline.expired())
            .finish()
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.apply_read_timeout()?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.apply_write_timeout()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.apply_write_timeout()?;
        self.inner.flush()
    }
}

/// Proton Bridge allows exactly one local loopback literal to bypass the proxy.
pub fn is_proton_loopback(host: &str) -> bool {
    host == "127.0.0.1"
}

/// Generate an RFC 1928 `CONNECT` request using DOMAINNAME addressing.
pub fn encode_connect_request(host: &str, port: u16) -> Result<Vec<u8>, BridgeError> {
    let domain = host.trim().trim_end_matches('.');
    if domain.is_empty() {
        return Err(BridgeError::Proxy(
            "SOCKS5 目标域名不得为空（禁止本地 DNS 解析）".to_string(),
        ));
    }
    if domain.len() > u8::MAX as usize {
        return Err(BridgeError::Proxy(
            "SOCKS5 域名长度超过 255 字节".to_string(),
        ));
    }
    if domain
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'/')
    {
        return Err(BridgeError::Proxy(
            "SOCKS5 目标域名包含非法字符".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(7 + domain.len());
    out.push(SOCKS_VERSION);
    out.push(CMD_CONNECT);
    out.push(0x00);
    out.push(ATYP_DOMAIN);
    out.push(domain.len() as u8);
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn connect_tcp(host: &str, port: u16, deadline: Deadline) -> Result<TcpStream, BridgeError> {
    if host.trim().is_empty() || port == 0 {
        return Err(BridgeError::Proxy(format!(
            "拒绝连接空地址 {host}:{port}"
        )));
    }
    let mut last_error = None;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|err| BridgeError::Proxy(format!("解析代理地址失败: {err}")))?;
    for address in addresses {
        let remaining = match deadline.remaining() {
            Ok(remaining) => remaining,
            Err(err) => return Err(BridgeError::Io(err)),
        };
        // # ALLOW_V4_NET: mail_bridge_socks5_tcp_connect
        match TcpStream::connect_timeout(&address, remaining.max(MIN_POLL_TIMEOUT)) {
            Ok(stream) => {
                stream
                    .set_nodelay(true)
                    .map_err(|err| BridgeError::Proxy(format!("设置 TCP_NODELAY 失败: {err}")))?;
                return Ok(stream);
            }
            Err(err) => last_error = Some(err),
        }
    }
    Err(BridgeError::Proxy(format!(
        "连接 SOCKS5 代理失败: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "无可用地址".to_string())
    )))
}

fn read_exact(stream: &mut DeadlineStream, buf: &mut [u8]) -> Result<(), BridgeError> {
    stream.read_exact(buf).map_err(BridgeError::Io)
}

fn read_socks_addr(stream: &mut DeadlineStream, atyp: u8) -> Result<(), BridgeError> {
    match atyp {
        ATYP_IPV4 => {
            let mut discard = [0u8; 4];
            read_exact(stream, &mut discard)?;
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len)?;
            let mut discard = vec![0u8; len[0] as usize];
            read_exact(stream, &mut discard)?;
        }
        ATYP_IPV6 => {
            let mut discard = [0u8; 16];
            read_exact(stream, &mut discard)?;
        }
        other => {
            return Err(BridgeError::Proxy(format!(
                "SOCKS5 应答返回未知地址类型 0x{other:02x}"
            )))
        }
    }
    let mut port = [0u8; 2];
    read_exact(stream, &mut port)?;
    Ok(())
}

fn perform_greeting(stream: &mut DeadlineStream, proxy: &ProxyEndpoint) -> Result<(), BridgeError> {
    let wants_auth = proxy
        .username
        .as_deref()
        .map(|value| !value.is_empty())
        .unwrap_or(false);
    let mut greeting = vec![SOCKS_VERSION];
    if wants_auth {
        greeting.push(2);
        greeting.push(METHOD_NO_AUTH);
        greeting.push(METHOD_USER_PASS);
    } else {
        greeting.push(1);
        greeting.push(METHOD_NO_AUTH);
    }
    stream.write_all(&greeting).map_err(BridgeError::Io)?;
    stream.flush().map_err(BridgeError::Io)?;

    let mut choice = [0u8; 2];
    read_exact(stream, &mut choice)?;
    if choice[0] != SOCKS_VERSION {
        return Err(BridgeError::Proxy(format!(
            "SOCKS5 握手版本异常: 0x{:02x}",
            choice[0]
        )));
    }
    match choice[1] {
        METHOD_NO_AUTH => Ok(()),
        METHOD_USER_PASS => {
            let username = proxy.username.as_deref().unwrap_or_default().as_bytes();
            let password = proxy.password.as_deref().unwrap_or_default().as_bytes();
            if username.is_empty() || password.is_empty() {
                return Err(BridgeError::Proxy(
                    "代理要求用户名/口令认证，但未提供完整凭据".to_string(),
                ));
            }
            if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
                return Err(BridgeError::Proxy("代理凭据长度超过 255 字节".to_string()));
            }
            let mut auth = Vec::with_capacity(3 + username.len() + password.len());
            auth.push(0x01);
            auth.push(username.len() as u8);
            auth.extend_from_slice(username);
            auth.push(password.len() as u8);
            auth.extend_from_slice(password);
            stream.write_all(&auth).map_err(BridgeError::Io)?;
            stream.flush().map_err(BridgeError::Io)?;

            let mut reply = [0u8; 2];
            read_exact(stream, &mut reply)?;
            if reply[0] != 0x01 || reply[1] != 0x00 {
                return Err(BridgeError::Proxy(
                    "SOCKS5 用户名/口令认证被拒绝".to_string(),
                ));
            }
            Ok(())
        }
        METHOD_NONE_ACCEPTABLE => Err(BridgeError::Proxy(
            "SOCKS5 代理拒绝所有可用认证方式".to_string(),
        )),
        other => Err(BridgeError::Proxy(format!(
            "SOCKS5 代理返回未知认证方式 0x{other:02x}"
        ))),
    }
}

pub fn connect_via_proxy(
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    deadline: Deadline,
) -> Result<DeadlineStream, BridgeError> {
    proxy.validate_present().map_err(BridgeError::Proxy)?;
    // # ALLOW_V4_NET: mail_bridge_socks5_proxy_tunnel
    let stream = connect_tcp(proxy.host.as_str(), proxy.port, deadline)?;
    let mut stream = DeadlineStream::new(stream, deadline);

    perform_greeting(&mut stream, proxy)?;

    let request = encode_connect_request(target_host, target_port)?;
    stream.write_all(&request).map_err(BridgeError::Io)?;
    stream.flush().map_err(BridgeError::Io)?;

    let mut header = [0u8; 4];
    read_exact(&mut stream, &mut header)?;
    if header[0] != SOCKS_VERSION {
        return Err(BridgeError::Proxy(format!(
            "SOCKS5 CONNECT 应答版本异常: 0x{:02x}",
            header[0]
        )));
    }
    if header[1] != 0x00 {
        return Err(BridgeError::Proxy(format!(
            "SOCKS5 CONNECT 失败，应答码 0x{:02x}",
            header[1]
        )));
    }
    read_socks_addr(&mut stream, header[3])?;
    Ok(stream)
}

pub fn open_plain_stream(frame: &SyncChannelParams) -> Result<DeadlineStream, BridgeError> {
    let deadline = Deadline::after(frame.timeout_ms);
    if frame.is_proton_bridge && is_proton_loopback(&frame.host) {
        // # ALLOW_V4_NET: mail_bridge_proton_loopback_connect
        let stream = connect_tcp(&frame.host, frame.port, deadline)?;
        return Ok(DeadlineStream::new(stream, deadline));
    }

    let proxy = frame.proxy.as_ref().ok_or_else(|| {
        BridgeError::ProxyRequired(format!(
            "拒绝直连非回环 IMAP 主机 {}：必须配置 SOCKS5 代理",
            frame.host
        ))
    })?;
    if proxy.host.trim().is_empty() || proxy.port == 0 {
        return Err(BridgeError::ProxyRequired(
            "拒绝连接：SOCKS5 代理地址为空".to_string(),
        ));
    }
    connect_via_proxy(proxy, &frame.host, frame.port, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn frame_with(host: &str, proxy: Option<ProxyEndpoint>, proton: bool) -> SyncChannelParams {
        SyncChannelParams {
            channel_id: "mch".to_string(),
            host: host.to_string(),
            port: 1143,
            tls_mode: crate::protocol::BridgeTlsMode::None,
            username: "u".to_string(),
            password: Some("p".to_string()),
            access_token: None,
            auth_mode: crate::protocol::MailAuthMode::Password,
            proxy,
            folder: "INBOX".to_string(),
            uidvalidity: None,
            last_uid: 0,
            max_messages: 10,
            is_proton_bridge: proton,
            timeout_ms: 2_000,
        }
    }

    #[test]
    fn connect_request_forces_domain_atyp() {
        let request = encode_connect_request("imap.example.com", 993).unwrap();
        assert_eq!(request[0], 0x05);
        assert_eq!(request[1], 0x01);
        assert_eq!(request[2], 0x00);
        assert_eq!(request[3], 0x03, "必须强制 ATYP=DOMAINNAME");
        assert_eq!(request[4] as usize, "imap.example.com".len());
        assert_eq!(&request[5..5 + 16], b"imap.example.com");
        assert_eq!(&request[21..23], &993u16.to_be_bytes());
        assert_ne!(request[3], 0x01);
    }

    #[test]
    fn only_ipv4_proton_loopback_is_whitelisted() {
        assert!(is_proton_loopback("127.0.0.1"));
        assert!(!is_proton_loopback("::1"));
        assert!(!is_proton_loopback("localhost"));
        assert!(!is_proton_loopback("127.0.0.2"));
        assert!(!is_proton_loopback(" 127.0.0.1 "));

        for host in ["::1", "localhost", "127.0.0.2"] {
            let frame = frame_with(host, None, true);
            assert!(matches!(
                open_plain_stream(&frame),
                Err(BridgeError::ProxyRequired(_))
            ));
        }
    }

    #[test]
    fn non_loopback_host_without_proxy_is_rejected() {
        let frame = frame_with("imap.example.com", None, false);
        assert!(matches!(
            open_plain_stream(&frame),
            Err(BridgeError::ProxyRequired(_))
        ));

        let frame = frame_with(
            "imap.example.com",
            Some(ProxyEndpoint {
                host: String::new(),
                port: 0,
                username: None,
                password: None,
            }),
            false,
        );
        assert!(matches!(
            open_plain_stream(&frame),
            Err(BridgeError::ProxyRequired(_))
        ));
    }

    #[test]
    fn deadline_errors_cleanly_when_proxy_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(2));
                drop(stream);
            }
        });
        let proxy = ProxyEndpoint {
            host: addr.ip().to_string(),
            port: addr.port(),
            username: None,
            password: None,
        };
        let start = Instant::now();
        let result = connect_via_proxy(
            &proxy,
            "imap.example.com",
            993,
            Deadline::after(150),
        );
        let err = result.unwrap_err();
        assert!(matches!(err, BridgeError::Io(_)), "unexpected: {err:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
        let _ = handle.join();
    }

    #[test]
    fn deadline_stream_rejects_zero_budget_before_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let _ = listener.accept();
        });
        let stream = TcpStream::connect(addr).unwrap();
        let deadline = Deadline::after(1);
        thread::sleep(Duration::from_millis(5));
        let mut stream = DeadlineStream::new(stream, deadline);
        let mut buf = [0u8; 1];
        let err = stream.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let _ = handle.join();
    }
}
