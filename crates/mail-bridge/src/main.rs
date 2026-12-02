//! Anchor Vault `mail-bridge` 隔离收件子进程骨架（P2A-CONTRACT）。
//!
//! 通信边界：仅经 `stdin`/`stdout` JSON-Lines 与主进程交互；零数据库访问、零主密钥持有。
//! 完整 SOCKS5 `ATYP=0x03` + Schannel 离线校链 + `EXAMINE` / `BODY.PEEK[]` 由批 1 `P2A-MAIL-BRIDGE` 实现。

use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const BRIDGE_PROTOCOL_VERSION: &str = "av-mail-bridge/v1";

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("protocol mismatch: {0}")]
    Protocol(String),
    #[error("tls error: {0}")]
    Tls(#[from] native_tls::Error),
    #[error("imap error: {0}")]
    Imap(#[from] imap::Error),
}

#[allow(dead_code)]
fn _keep_deps_linked() -> &'static str {
    let _ = std::any::type_name::<BridgeError>();
    BRIDGE_PROTOCOL_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeRequest {
    Handshake { protocol_version: String },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeResponse {
    HandshakeAck {
        protocol_version: String,
        accepted: bool,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecret(String);

impl std::fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralSecret(<redacted>)")
    }
}

fn handle_line(line: &str) -> BridgeResponse {
    match serde_json::from_str::<BridgeRequest>(line) {
        Ok(BridgeRequest::Handshake { protocol_version }) => BridgeResponse::HandshakeAck {
            accepted: protocol_version == BRIDGE_PROTOCOL_VERSION,
            protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
        },
        Ok(BridgeRequest::Shutdown) => BridgeResponse::HandshakeAck {
            protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
            accepted: true,
        },
        Err(err) => BridgeResponse::Error {
            code: "invalid_request".to_string(),
            message: err.to_string(),
        },
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_shutdown = matches!(
            serde_json::from_str::<BridgeRequest>(trimmed),
            Ok(BridgeRequest::Shutdown)
        );
        let resp = handle_line(trimmed);
        if let Ok(json) = serde_json::to_string(&resp) {
            let _ = writeln!(out, "{json}");
            let _ = out.flush();
        }
        if is_shutdown {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_accepts_expected_protocol_version() {
        let req = serde_json::to_string(&BridgeRequest::Handshake {
            protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
        })
        .unwrap();
        let resp = handle_line(&req);
        assert_eq!(
            resp,
            BridgeResponse::HandshakeAck {
                protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
                accepted: true,
            }
        );
    }
}
