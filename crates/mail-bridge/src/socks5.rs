//! 自实现 RFC 1928 SOCKS5 连接器（约 120 行核心逻辑）。
//!
//! 强约束：
//! * `CONNECT` 必须使用 `ATYP = 0x03 (DOMAINNAME)`，由代理端解析 IMAP 目标域名，
//!   本地绝不向 DNS 查询 IMAP 服务器域名；
//! * 非 Proton Bridge 回环地址在缺少代理时硬拒绝，不允许静默直连；
//! * 仅支持 SOCKS5（`0x05`）与可选 RFC 1929 用户名/口令认证。

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::protocol::{ProxyEndpoint, SyncChannelFrame};
use crate::BridgeError;

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Proton Bridge 允许的本地回环地址：仅 IPv4 字面量 `127.0.0.1` 可绕过代理。
///
/// 明确拒绝 `::1`、`localhost` 与任何其它写法，避免 IPv6/别名解析把
/// “仅本地 Proton Bridge”例外扩大为不可审计的任意直连。
pub fn is_proton_loopback(host: &str) -> bool {
    host == "127.0.0.1"
}

/// 生成 RFC 1928 `CONNECT` 请求（域名寻址）。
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

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), BridgeError> {
    stream.read_exact(buf).map_err(BridgeError::Io)
}

fn read_socks_addr(stream: &mut TcpStream, atyp: u8) -> Result<(), BridgeError> {
    match atyp {
        ATYP_IPV4 => {
            let mut discard = [0u8; 4];
            read_exact(stream, &mut discard)?;
        }
        ATYP_IPV6 => {
            let mut discard = [0u8; 16];
            read_exact(stream, &mut discard)?;
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len)?;
            let mut discard = vec![0u8; len[0] as usize];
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

fn perform_greeting(stream: &mut TcpStream, proxy: &ProxyEndpoint) -> Result<(), BridgeError> {
    let wants_auth = proxy
        .username
        .as_deref()
        .map(|value| !value.is_empty())
        .unwrap_or(false)
        && proxy
            .password
            .as_deref()
            .map(|value| !value.is_empty())
            .unwrap_or(false);

    let mut greeting = Vec::with_capacity(4);
    greeting.push(SOCKS_VERSION);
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
                    "SOCKS5 用户名/口令认证被代理拒绝".to_string(),
                ));
            }
            Ok(())
        }
        METHOD_NONE_ACCEPTABLE => Err(BridgeError::Proxy(
            "SOCKS5 代理不接受任何可用认证方式".to_string(),
        )),
        other => Err(BridgeError::Proxy(format!(
            "SOCKS5 代理选择未协商的认证方式 0x{other:02x}"
        ))),
    }
}

pub fn connect_via_proxy(
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, BridgeError> {
    if proxy.host.trim().is_empty() || proxy.port == 0 {
        return Err(BridgeError::Proxy("SOCKS5 代理地址为空".to_string()));
    }
    // 注意：这里只解析代理自身地址；IMAP 目标域名始终以 ATYP=0x03 交给代理解析。
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .map_err(|err| BridgeError::Proxy(format!("连接 SOCKS5 代理失败: {err}")))?;
    stream
        .set_nodelay(true)
        .map_err(|err| BridgeError::Proxy(format!("设置代理 TCP_NODELAY 失败: {err}")))?;

    perform_greeting(&mut stream, proxy)?;

    let request = encode_connect_request(target_host, target_port)?;
    stream.write_all(&request).map_err(BridgeError::Io)?;
    stream.flush().map_err(BridgeError::Io)?;

    let mut head = [0u8; 4];
    read_exact(&mut stream, &mut head)?;
    if head[0] != SOCKS_VERSION {
        return Err(BridgeError::Proxy(format!(
            "SOCKS5 CONNECT 应答版本异常: 0x{:02x}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(BridgeError::Proxy(format!(
            "SOCKS5 CONNECT 被拒绝，REP=0x{:02x}",
            head[1]
        )));
    }
    read_socks_addr(&mut stream, head[3])?;
    Ok(stream)
}

/// 打开到 IMAP 服务器的明文 TCP 通道（TLS 由调用方按模式升级）。
///
/// 非 Proton Bridge 回环目标必须提供非空代理；否则直接拒绝。
pub fn open_plain_stream(frame: &SyncChannelFrame) -> Result<TcpStream, BridgeError> {
    let loopback = is_proton_loopback(&frame.host);
    if frame.is_proton_bridge && loopback {
        if let Some(proxy) = frame.proxy.as_ref() {
            if !proxy.host.trim().is_empty() && proxy.port != 0 {
                return connect_via_proxy(proxy, &frame.host, frame.port);
            }
        }
        return TcpStream::connect((frame.host.as_str(), frame.port)).map_err(|err| {
            BridgeError::Proxy(format!(
                "连接本地 Proton Bridge {}:{} 失败: {err}",
                frame.host, frame.port
            ))
        });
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
    connect_via_proxy(proxy, &frame.host, frame.port)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // 不得出现 IPv4 ATYP 或任何本地解析后的地址字节。
        assert_ne!(request[3], 0x01);
    }

    #[test]
    fn only_ipv4_proton_loopback_is_whitelisted() {
        assert!(is_proton_loopback("127.0.0.1"));
        assert!(!is_proton_loopback("::1"));
        assert!(!is_proton_loopback("localhost"));
        assert!(!is_proton_loopback("127.0.0.2"));
        assert!(!is_proton_loopback(" 127.0.0.1 "));

        let frame = SyncChannelFrame {
            channel_id: "mch".to_string(),
            host: "::1".to_string(),
            port: 1143,
            tls_mode: crate::protocol::BridgeTlsMode::None,
            username: "u".to_string(),
            password: "p".to_string(),
            proxy: None,
            folder: "INBOX".to_string(),
            uidvalidity: None,
            last_uid: 0,
            max_messages: 10,
            is_proton_bridge: true,
        };
        assert!(matches!(
            open_plain_stream(&frame),
            Err(BridgeError::ProxyRequired(_))
        ));
    }

    #[test]
    fn missing_proxy_for_non_loopback_is_hard_refused() {
        let frame = SyncChannelFrame {
            channel_id: "mch".to_string(),
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: crate::protocol::BridgeTlsMode::ImplicitTls,
            username: "u".to_string(),
            password: "p".to_string(),
            proxy: None,
            folder: "INBOX".to_string(),
            uidvalidity: None,
            last_uid: 0,
            max_messages: 10,
            is_proton_bridge: false,
        };
        assert!(matches!(
            open_plain_stream(&frame),
            Err(BridgeError::ProxyRequired(_))
        ));

        let mut empty_proxy = frame.clone();
        empty_proxy.proxy = Some(ProxyEndpoint {
            host: "  ".to_string(),
            port: 0,
            username: None,
            password: None,
        });
        assert!(matches!(
            open_plain_stream(&empty_proxy),
            Err(BridgeError::ProxyRequired(_))
        ));
    }

    #[test]
    fn proton_loopback_may_connect_directly() {
        // 端口 9 通常无服务；这里只验证不会因“缺少代理”被提前拒绝。
        let frame = SyncChannelFrame {
            channel_id: "mch".to_string(),
            host: "127.0.0.1".to_string(),
            port: 9,
            tls_mode: crate::protocol::BridgeTlsMode::None,
            username: "u".to_string(),
            password: "p".to_string(),
            proxy: None,
            folder: "INBOX".to_string(),
            uidvalidity: None,
            last_uid: 0,
            max_messages: 10,
            is_proton_bridge: true,
        };
        let result = open_plain_stream(&frame);
        assert!(!matches!(result, Err(BridgeError::ProxyRequired(_))));
    }
}
