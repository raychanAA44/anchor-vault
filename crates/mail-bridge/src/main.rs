//! Anchor Vault `mail-bridge` 隔离只读 IMAP / Proton Bridge 侧车。
//!
//! 通信边界：仅经 `stdin`/`stdout` JSON-Lines 与主进程交互；零数据库访问、零主密钥持有。
//!
//! 协议：
//! 1. 客户端必须先发送 `Handshake { protocol_version }`；
//! 2. 收到 `HandshakeAck { accepted: true }` 前，任何 `SyncChannel` 帧都被拒绝并以非零码退出；
//! 3. 版本不匹配时返回 `accepted: false` 并以非零码退出；
//! 4. `SyncChannel` 只执行 `EXAMINE` + `BODY.PEEK[]`，逐条以 Base64 RFC822 回传；
//! 5. `Shutdown` 后进程以 0 退出。

mod imap_fetcher;
mod protocol;
mod socks5;
mod tls;

use std::io::{self, BufRead, Read, Write};

use thiserror::Error;
use zeroize::Zeroize;

use crate::imap_fetcher::{FetchCursor, ImapFetcher, MailFetcher};
use crate::protocol::{base64_encode, BridgeRequest, BridgeResponse, BRIDGE_PROTOCOL_VERSION};

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("proxy required: {0}")]
    ProxyRequired(String),
    #[error("proxy error: {0}")]
    Proxy(String),
    #[error("tls validation failed: {0}")]
    TlsValidation(String),
    #[error("tls error: {0}")]
    Tls(#[from] native_tls::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("imap error: {0}")]
    Imap(#[from] imap::Error),
}

impl BridgeError {
    fn code(&self) -> &'static str {
        match self {
            BridgeError::Protocol(_) => "protocol",
            BridgeError::ProxyRequired(_) => "proxy_required",
            BridgeError::Proxy(_) => "proxy",
            BridgeError::TlsValidation(_) => "tls_validation",
            BridgeError::Tls(_) => "tls",
            BridgeError::Io(_) => "io",
            BridgeError::Imap(_) => "imap",
        }
    }
}

fn write_response(out: &mut dyn Write, response: &BridgeResponse) -> io::Result<()> {
    let mut encoded = serde_json::to_string(response).map_err(|err| {
        io::Error::new(io::ErrorKind::InvalidData, format!("协议序列化失败: {err}"))
    })?;
    let result = writeln!(out, "{encoded}").and_then(|_| out.flush());
    encoded.zeroize();
    result
}

fn write_error(out: &mut dyn Write, err: &BridgeError) {
    let _ = write_response(
        out,
        &BridgeResponse::Error {
            code: err.code().to_string(),
            message: err.to_string(),
        },
    );
}

fn process_sync(
    frame: &mut protocol::SyncChannelFrame,
    out: &mut dyn Write,
) -> Result<(), BridgeError> {
    if frame.channel_id.trim().is_empty() {
        return Err(BridgeError::Protocol("channel_id 不得为空".to_string()));
    }
    if frame.folder.trim().is_empty() {
        return Err(BridgeError::Protocol("folder 不得为空".to_string()));
    }
    if !matches!(
        frame.tls_mode,
        protocol::BridgeTlsMode::ImplicitTls
            | protocol::BridgeTlsMode::Starttls
            | protocol::BridgeTlsMode::None
    ) {
        return Err(BridgeError::Protocol("tls_mode 非法".to_string()));
    }

    write_response(
        out,
        &BridgeResponse::SyncStarted {
            channel_id: frame.channel_id.clone(),
        },
    )?;

    let mut fetcher = ImapFetcher::connect_and_login(frame)?;
    // 认证已完成：立即清零口令字段，后续错误日志/退出路径不再持有明文。
    frame.zeroize_credentials();

    let cursor = FetchCursor {
        folder: frame.folder.clone(),
        stored_uidvalidity: frame.uidvalidity,
        last_uid: frame.last_uid,
        max_messages: frame.max_messages.clamp(1, 500),
    };
    let batch = fetcher.fetch_since(cursor)?;

    for message in &batch.messages {
        write_response(
            out,
            &BridgeResponse::SyncMessage {
                channel_id: frame.channel_id.clone(),
                uidvalidity: batch.uidvalidity,
                uid: message.uid,
                raw_message_base64: base64_encode(&message.raw_eml),
            },
        )?;
    }

    write_response(
        out,
        &BridgeResponse::SyncCompleted {
            channel_id: frame.channel_id.clone(),
            uidvalidity: batch.uidvalidity,
            fetched_count: batch.messages.len() as u32,
            uidvalidity_reset: batch.uidvalidity_reset,
        },
    )?;
    let _ = fetcher.logout();
    Ok(())
}

/// 处理一行协议帧；返回 `Ok(true)` 表示应退出进程。
fn process_line(
    line: &str,
    handshaken: &mut bool,
    out: &mut dyn Write,
) -> Result<bool, BridgeError> {
    let request: BridgeRequest = serde_json::from_str(line)
        .map_err(|err| BridgeError::Protocol(format!("无法解析协议帧: {err}")))?;

    if !*handshaken {
        match request {
            BridgeRequest::Handshake { protocol_version } => {
                let accepted = protocol_version == BRIDGE_PROTOCOL_VERSION;
                write_response(
                    out,
                    &BridgeResponse::HandshakeAck {
                        protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
                        accepted,
                    },
                )?;
                if !accepted {
                    return Err(BridgeError::Protocol(format!(
                        "协议版本不匹配：客户端 {protocol_version}，服务端 {BRIDGE_PROTOCOL_VERSION}"
                    )));
                }
                *handshaken = true;
                Ok(false)
            }
            _ => Err(BridgeError::Protocol(
                "必须先完成 av-mail-bridge/v1 握手，拒绝接收凭据/同步帧".to_string(),
            )),
        }
    } else {
        match request {
            BridgeRequest::Handshake { protocol_version } => {
                let accepted = protocol_version == BRIDGE_PROTOCOL_VERSION;
                write_response(
                    out,
                    &BridgeResponse::HandshakeAck {
                        protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
                        accepted,
                    },
                )?;
                if !accepted {
                    return Err(BridgeError::Protocol("重复握手协议版本不匹配".to_string()));
                }
                Ok(false)
            }
            BridgeRequest::SyncChannel(mut frame) => {
                process_sync(&mut frame, out)?;
                Ok(false)
            }
            BridgeRequest::Shutdown => {
                write_response(out, &BridgeResponse::ShutdownAck)?;
                Ok(true)
            }
        }
    }
}

/// 单帧硬上限：任何超过 1 MiB 的 stdin 行都在解析 JSON 前拒绝，避免无界内存。
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

fn run_loop(input: impl BufRead, out: &mut dyn Write) -> i32 {
    let mut input = input;
    let mut handshaken = false;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        // `take(MAX + 1)` 只允许最多多读 1 字节，用于区分“恰好上限”和“超限”。
        let mut limited = (&mut input).take(MAX_FRAME_BYTES as u64 + 1);
        let read = match limited.read_until(b'\n', &mut line) {
            Ok(read) => read,
            Err(err) => {
                line.zeroize();
                write_error(out, &BridgeError::Io(err));
                return 1;
            }
        };
        if read == 0 {
            break;
        }
        if line.len() > MAX_FRAME_BYTES {
            line.zeroize();
            write_error(
                out,
                &BridgeError::Protocol(format!(
                    "协议帧超过 {MAX_FRAME_BYTES} 字节上限，已拒绝并终止"
                )),
            );
            return 1;
        }
        let trimmed = match std::str::from_utf8(&line) {
            Ok(text) => text.trim(),
            Err(_) => {
                line.zeroize();
                write_error(
                    out,
                    &BridgeError::Protocol("协议帧不是合法 UTF-8".to_string()),
                );
                return 1;
            }
        };
        if trimmed.is_empty() {
            line.zeroize();
            continue;
        }
        let outcome = process_line(trimmed, &mut handshaken, out);
        line.zeroize();
        match outcome {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(err) => {
                write_error(out, &err);
                return 1;
            }
        }
    }
    // stdin 关闭但未收到 Shutdown：视为父进程异常退出，非零退出。
    1
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let code = run_loop(stdin.lock(), &mut stdout);
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn run(input: &str) -> (i32, Vec<BridgeResponse>) {
        let mut out = Vec::new();
        let code = run_loop(Cursor::new(input.as_bytes()), &mut out);
        let responses = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (code, responses)
    }

    #[test]
    fn handshake_accepts_expected_protocol_version() {
        let (code, responses) = run(&format!(
            "{{\"op\":\"handshake\",\"protocol_version\":\"{BRIDGE_PROTOCOL_VERSION}\"}}\n\
             {{\"op\":\"shutdown\"}}\n"
        ));
        assert_eq!(code, 0);
        assert_eq!(
            responses[0],
            BridgeResponse::HandshakeAck {
                protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
                accepted: true,
            }
        );
        assert_eq!(responses[1], BridgeResponse::ShutdownAck);
    }

    #[test]
    fn handshake_rejects_version_mismatch_with_nonzero_exit() {
        let (code, responses) = run(&format!(
            "{{\"op\":\"handshake\",\"protocol_version\":\"av-mail-bridge/v0\"}}\n"
        ));
        assert_eq!(code, 1);
        assert_eq!(
            responses[0],
            BridgeResponse::HandshakeAck {
                protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
                accepted: false,
            }
        );
    }

    #[test]
    fn oversized_frame_is_rejected_before_json_parse() {
        let mut input = vec![b'a'; MAX_FRAME_BYTES + 1];
        input.push(b'\n');
        let mut out = Vec::new();
        let code = run_loop(Cursor::new(input), &mut out);
        assert_eq!(code, 1);
        let responses: Vec<BridgeResponse> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(responses.len(), 1);
        match &responses[0] {
            BridgeResponse::Error { code, message } => {
                assert_eq!(code, "protocol");
                assert!(message.contains("上限"), "message={message}");
            }
            other => panic!("expected protocol error, got {other:?}"),
        }
    }

    #[test]
    fn credentials_are_rejected_before_handshake() {
        let (code, responses) = run(
            "{\"op\":\"sync_channel\",\"channel_id\":\"mch\",\"host\":\"imap.example.com\",\"port\":993,\
             \"tls_mode\":\"implicit_tls\",\"username\":\"u\",\"password\":\"p\",\"folder\":\"INBOX\",\
             \"last_uid\":0,\"max_messages\":10,\"is_proton_bridge\":false}\n",
        );
        assert_eq!(code, 1);
        assert!(matches!(responses[0], BridgeResponse::Error { .. }));
        let encoded = format!("{:?}", responses[0]);
        assert!(!encoded.contains("\"p\""));
    }
}
