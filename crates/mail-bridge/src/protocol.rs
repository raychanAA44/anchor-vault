//! stdio JSON-Lines 协议定义（`av-mail-bridge/v1`）。
//!
//! 安全约束：
//! * 口令/代理口令字段一律 `Zeroize + ZeroizeOnDrop`，`Debug` 输出 `<redacted>`；
//! * 协议帧不含数据库指针、主密钥或任何本地路径；
//! * 主进程必须在收到 `HandshakeAck { accepted: true }` 后才允许发送凭据帧。

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const BRIDGE_PROTOCOL_VERSION: &str = "av-mail-bridge/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeTlsMode {
    ImplicitTls,
    Starttls,
    None,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SyncChannelFrame {
    pub channel_id: String,
    pub host: String,
    pub port: u16,
    #[zeroize(skip)]
    pub tls_mode: BridgeTlsMode,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyEndpoint>,
    pub folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    pub last_uid: u32,
    pub max_messages: u32,
    pub is_proton_bridge: bool,
}

impl std::fmt::Debug for SyncChannelFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncChannelFrame")
            .field("channel_id", &self.channel_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("proxy", &self.proxy)
            .field("folder", &self.folder)
            .field("uidvalidity", &self.uidvalidity)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("is_proton_bridge", &self.is_proton_bridge)
            .finish()
    }
}

impl SyncChannelFrame {
    /// 认证完成后仅清零口令字段，保留非敏感元数据用于日志/应答。
    pub fn zeroize_credentials(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        if let Some(proxy) = self.proxy.as_mut() {
            if let Some(username) = proxy.username.as_mut() {
                username.zeroize();
            }
            if let Some(password) = proxy.password.as_mut() {
                password.zeroize();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeRequest {
    Handshake { protocol_version: String },
    SyncChannel(SyncChannelFrame),
    Shutdown,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeResponse {
    HandshakeAck {
        protocol_version: String,
        accepted: bool,
    },
    SyncStarted {
        channel_id: String,
    },
    SyncMessage {
        channel_id: String,
        uidvalidity: u32,
        uid: u32,
        raw_message_base64: String,
    },
    SyncCompleted {
        channel_id: String,
        uidvalidity: u32,
        fetched_count: u32,
        uidvalidity_reset: bool,
    },
    ShutdownAck,
    Error {
        code: String,
        message: String,
    },
}

impl std::fmt::Debug for BridgeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeResponse::HandshakeAck {
                protocol_version,
                accepted,
            } => f
                .debug_struct("HandshakeAck")
                .field("protocol_version", protocol_version)
                .field("accepted", accepted)
                .finish(),
            BridgeResponse::SyncStarted { channel_id } => f
                .debug_struct("SyncStarted")
                .field("channel_id", channel_id)
                .finish(),
            BridgeResponse::SyncMessage {
                channel_id,
                uidvalidity,
                uid,
                ..
            } => f
                .debug_struct("SyncMessage")
                .field("channel_id", channel_id)
                .field("uidvalidity", uidvalidity)
                .field("uid", uid)
                .field("raw_message_base64", &"<redacted>")
                .finish(),
            BridgeResponse::SyncCompleted {
                channel_id,
                uidvalidity,
                fetched_count,
                uidvalidity_reset,
            } => f
                .debug_struct("SyncCompleted")
                .field("channel_id", channel_id)
                .field("uidvalidity", uidvalidity)
                .field("fetched_count", fetched_count)
                .field("uidvalidity_reset", uidvalidity_reset)
                .finish(),
            BridgeResponse::ShutdownAck => f.write_str("ShutdownAck"),
            BridgeResponse::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

/// 标准 Base64（RFC 4648）编码：侧车不额外引入 base64 依赖。
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn sensitive_debug_is_redacted() {
        let frame = SyncChannelFrame {
            channel_id: "mch_1".to_string(),
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: BridgeTlsMode::ImplicitTls,
            username: "user@example.com".to_string(),
            password: "s3cr3t-otp".to_string(),
            proxy: Some(ProxyEndpoint {
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: Some("proxy-user".to_string()),
                password: Some("proxy-pass".to_string()),
            }),
            folder: "INBOX".to_string(),
            uidvalidity: None,
            last_uid: 0,
            max_messages: 10,
            is_proton_bridge: false,
        };
        let debug = format!("{frame:?}");
        assert!(!debug.contains("s3cr3t-otp"));
        assert!(!debug.contains("proxy-pass"));
        assert!(debug.contains("<redacted>"));
    }
}
