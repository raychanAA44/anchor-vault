//! Framed NDJSON protocol (`av-mail-bridge/v1`).
//!
//! Every frame is a flat JSON object carrying a mandatory envelope:
//! `{ frame_version: 1, req_id, seq, is_final, op, ... }`.
//!
//! Security constraints:
//! * credentials are `Zeroize + ZeroizeOnDrop`, and every `Debug` impl redacts;
//! * the framed `Debug` output never prints body values (tokens / EML / data URIs);
//! * a hard per-frame limit of [`MAX_FRAME_BYTES`] is enforced before parsing.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const BRIDGE_PROTOCOL_VERSION: &str = "av-mail-bridge/v1";
pub const FRAME_VERSION: u32 = 1;
/// Hard cap for a single NDJSON frame (serialized UTF-8 bytes, excluding `\n`).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub frame_version: u32,
    pub req_id: u64,
    pub seq: u32,
    pub is_final: bool,
    pub op: String,
    #[serde(flatten)]
    pub body: Map<String, Value>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Body values may contain OAuth tokens, proxy passwords, full EML or
        // remote-image data URIs. Never render any of them.
        let keys = self.body.keys().cloned().collect::<BTreeSet<_>>();
        f.debug_struct("Frame")
            .field("frame_version", &self.frame_version)
            .field("req_id", &self.req_id)
            .field("seq", &self.seq)
            .field("is_final", &self.is_final)
            .field("op", &self.op)
            .field("body_keys", &keys)
            .finish()
    }
}

impl Frame {
    #[cfg(test)]
    pub fn request(req_id: u64, op: &str, body: Value) -> Result<Self, String> {
        let body = body
            .as_object()
            .cloned()
            .ok_or_else(|| "协议帧 body 必须是 JSON 对象".to_string())?;
        Ok(Self {
            frame_version: FRAME_VERSION,
            req_id,
            seq: 0,
            is_final: true,
            op: op.to_string(),
            body,
        })
    }

    pub fn stream(req_id: u64, seq: u32, is_final: bool, op: &str, body: Value) -> Self {
        let body = body.as_object().cloned().unwrap_or_default();
        Self {
            frame_version: FRAME_VERSION,
            req_id,
            seq,
            is_final,
            op: op.to_string(),
            body,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.body.get(key).and_then(Value::as_str)
    }

    #[cfg(test)]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.body.get(key).and_then(Value::as_bool)
    }

    pub fn parse_body<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_value(Value::Object(self.body.clone()))
            .map_err(|err| format!("协议帧 body 字段非法: {err}"))
    }
}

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

impl ProxyEndpoint {
    pub fn validate_present(&self) -> Result<(), String> {
        if self.host.trim().is_empty() || self.port == 0 {
            return Err("SOCKS5 代理地址为空".to_string());
        }
        Ok(())
    }
}

impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAuthMode {
    Password,
    Xoauth2,
}

impl fmt::Debug for MailAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MailAuthMode::Password => f.write_str("Password"),
            MailAuthMode::Xoauth2 => f.write_str("Xoauth2"),
        }
    }
}

impl Default for MailAuthMode {
    fn default() -> Self {
        Self::Password
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SyncChannelParams {
    pub channel_id: String,
    pub host: String,
    pub port: u16,
    #[zeroize(skip)]
    pub tls_mode: BridgeTlsMode,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub auth_mode: MailAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyEndpoint>,
    pub folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    pub last_uid: u32,
    pub max_messages: u32,
    pub is_proton_bridge: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    120_000
}

impl SyncChannelParams {
    pub fn zeroize_credentials(&mut self) {
        self.password.zeroize();
        self.access_token.zeroize();
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.username.zeroize();
            proxy.password.zeroize();
        }
    }
}

impl fmt::Debug for SyncChannelParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncChannelParams")
            .field("channel_id", &self.channel_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("auth_mode", &self.auth_mode)
            .field("proxy", &self.proxy)
            .field("folder", &self.folder)
            .field("uidvalidity", &self.uidvalidity)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("is_proton_bridge", &self.is_proton_bridge)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OAuthTokenParams {
    pub provider: String,
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_verifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub grant_type: String,
    pub proxy: ProxyEndpoint,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for OAuthTokenParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenParams")
            .field("provider", &self.provider)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("grant_type", &self.grant_type)
            .field("proxy", &self.proxy)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WorkerSyncParams {
    pub channel_id: String,
    pub endpoint_url: String,
    pub bearer_token: String,
    pub proxy: ProxyEndpoint,
    pub last_uid: u32,
    pub max_messages: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for WorkerSyncParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerSyncParams")
            .field("channel_id", &self.channel_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("bearer_token", &"<redacted>")
            .field("proxy", &self.proxy)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteImageSlot {
    pub slot_index: u32,
    pub url: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RemoteImageParams {
    #[zeroize(skip)]
    pub slots: Vec<RemoteImageSlot>,
    pub proxy: ProxyEndpoint,
    #[serde(default = "default_remote_image_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_remote_image_timeout_ms() -> u64 {
    30_000
}

impl fmt::Debug for RemoteImageParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteImageParams")
            .field("slot_count", &self.slots.len())
            .field("proxy", &self.proxy)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Base64 encoder with RFC 4648 padding. Kept dependency-free so the sidecar
/// never needs an extra crate just to move EML/image bytes over NDJSON.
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
    fn frame_roundtrip_keeps_envelope_and_body() {
        let frame = Frame::request(
            7,
            "oauth_token",
            serde_json::json!({"access_token": "secret", "expires_in": 3600}),
        )
        .unwrap();
        let encoded = serde_json::to_string(&frame).unwrap();
        let decoded: Frame = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.frame_version, FRAME_VERSION);
        assert_eq!(decoded.req_id, 7);
        assert_eq!(decoded.seq, 0);
        assert!(decoded.is_final);
        assert_eq!(decoded.get_str("access_token"), Some("secret"));
    }

    #[test]
    fn debug_never_leaks_frame_values() {
        let params = SyncChannelParams {
            channel_id: "mch".to_string(),
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: BridgeTlsMode::ImplicitTls,
            username: "user@example.com".to_string(),
            password: Some("s3cr3t-otp".to_string()),
            access_token: Some("ya29.secret".to_string()),
            auth_mode: MailAuthMode::Password,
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
            timeout_ms: 1000,
        };
        let debug = format!("{params:?}");
        assert!(!debug.contains("s3cr3t-otp"));
        assert!(!debug.contains("proxy-pass"));
        assert!(!debug.contains("ya29.secret"));
        assert!(debug.contains("<redacted>"));

        let frame = Frame::request(
            1,
            "oauth_token",
            serde_json::json!({"access_token": "ya29.secret", "raw_eml": "From: x"}),
        )
        .unwrap();
        let debug = format!("{frame:?}");
        assert!(!debug.contains("ya29.secret"));
        assert!(!debug.contains("From: x"));
        assert!(debug.contains("access_token"));
    }

    #[test]
    fn body_typed_parsing_rejects_unknown_shapes() {
        let frame = Frame::request(1, "sync_channel", serde_json::json!({})).unwrap();
        assert!(frame.parse_body::<SyncChannelParams>().is_err());
    }
}
