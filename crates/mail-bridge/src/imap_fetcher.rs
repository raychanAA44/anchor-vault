//! 严格只读 IMAP 拉取器：`EXAMINE` + `UID SEARCH` + `UID FETCH (UID BODY.PEEK[])`。
//!
//! 红线：
//! * 永不调用 `SELECT`（避免服务端隐式置 `\Seen`）；
//! * 永不发送 `STORE` / `BODY[]`；
//! * `UIDVALIDITY` 变化时视为邮箱代次重置，从 UID 1 重新拉取。

use std::io::{Read, Write};
use std::net::TcpStream;

use serde::{Deserialize, Serialize};

use crate::protocol::{BridgeTlsMode, SyncChannelFrame};
use crate::socks5::{is_proton_loopback, open_plain_stream};
use crate::tls::wrap_tls;
use crate::BridgeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchCursor {
    pub folder: String,
    pub stored_uidvalidity: Option<u32>,
    pub last_uid: u32,
    pub max_messages: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedMessage {
    pub uid: u32,
    pub raw_eml: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct FetchBatch {
    pub uidvalidity: u32,
    pub uidvalidity_reset: bool,
    pub messages: Vec<FetchedMessage>,
}

pub trait MailFetcher {
    fn fetch_since(&mut self, cursor: FetchCursor) -> Result<FetchBatch, BridgeError>;
}

pub(crate) enum Transport {
    Plain(TcpStream),
    Tls(crate::tls::TlsTransport<TcpStream>),
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Plain(_) => f.write_str("Transport::Plain(<tcp>)"),
            Transport::Tls(_) => f.write_str("Transport::Tls(<tls>)"),
        }
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.read(buf),
            Transport::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.write(buf),
            Transport::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Transport::Plain(stream) => stream.flush(),
            Transport::Tls(stream) => stream.flush(),
        }
    }
}

fn read_line(stream: &mut TcpStream) -> Result<String, BridgeError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).map_err(BridgeError::Io)?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > 16 * 1024 {
            return Err(BridgeError::Protocol("IMAP 应答行过长".to_string()));
        }
    }
    let text = String::from_utf8_lossy(&line).trim_end().to_string();
    Ok(text)
}

/// 在 TLS 升级前手工消费 IMAP 明文 greeting（逐字节读取，绝不过读）。
fn read_plain_greeting(stream: &mut TcpStream) -> Result<(), BridgeError> {
    loop {
        let line = read_line(stream)?;
        if line.starts_with("* OK") || line.starts_with("* PREAUTH") {
            return Ok(());
        }
        if line.starts_with("* BYE") {
            return Err(BridgeError::Protocol(format!(
                "IMAP 服务端拒绝连接: {line}"
            )));
        }
        // 多行 greeting 的其余行继续消费。
    }
}

fn run_starttls_upgrade(stream: &mut TcpStream) -> Result<(), BridgeError> {
    stream
        .write_all(b"xSTARTTLS STARTTLS\r\n")
        .map_err(BridgeError::Io)?;
    stream.flush().map_err(BridgeError::Io)?;
    loop {
        let line = read_line(stream)?;
        if line.starts_with("xSTARTTLS OK") {
            return Ok(());
        }
        if line.starts_with("xSTARTTLS NO") || line.starts_with("xSTARTTLS BAD") {
            return Err(BridgeError::Protocol(format!("STARTTLS 被拒绝: {line}")));
        }
    }
}

pub struct ImapFetcher {
    session: imap::Session<Transport>,
}

impl ImapFetcher {
    pub fn connect_and_login(frame: &SyncChannelFrame) -> Result<Self, BridgeError> {
        match frame.tls_mode {
            BridgeTlsMode::None if !(frame.is_proton_bridge && is_proton_loopback(&frame.host)) => {
                return Err(BridgeError::TlsValidation(
                    "tls_mode=none 仅允许本地 Proton Bridge 回环地址".to_string(),
                ));
            }
            _ => {}
        }

        let plain = open_plain_stream(frame)?;
        let transport = match frame.tls_mode {
            BridgeTlsMode::ImplicitTls => Transport::Tls(wrap_tls(plain, frame.host.as_str())?),
            BridgeTlsMode::Starttls => {
                let mut plain = plain;
                read_plain_greeting(&mut plain)?;
                run_starttls_upgrade(&mut plain)?;
                Transport::Tls(wrap_tls(plain, frame.host.as_str())?)
            }
            BridgeTlsMode::None => Transport::Plain(plain),
        };

        let mut client = imap::Client::new(transport);
        if matches!(
            frame.tls_mode,
            BridgeTlsMode::ImplicitTls | BridgeTlsMode::None
        ) {
            client
                .read_greeting()
                .map_err(|err| BridgeError::Protocol(format!("读取 IMAP greeting 失败: {err}")))?;
        }
        let session = client
            .login(frame.username.as_str(), frame.password.as_str())
            .map_err(|(err, _client)| {
                BridgeError::Protocol(format!("IMAP 登录失败（只读账户或口令错误）: {err}"))
            })?;
        Ok(Self { session })
    }

    #[cfg(test)]
    pub fn from_session(session: imap::Session<Transport>) -> Self {
        Self { session }
    }

    pub fn logout(mut self) -> Result<(), BridgeError> {
        self.session
            .logout()
            .map_err(|err| BridgeError::Protocol(format!("IMAP LOGOUT 失败: {err}")))
    }
}

impl MailFetcher for ImapFetcher {
    fn fetch_since(&mut self, cursor: FetchCursor) -> Result<FetchBatch, BridgeError> {
        // 只读选中：EXAMINE 绝不修改 \Seen。
        let mailbox = self
            .session
            .examine(cursor.folder.as_str())
            .map_err(|err| BridgeError::Protocol(format!("IMAP EXAMINE 失败: {err}")))?;
        let uidvalidity = mailbox.uid_validity.unwrap_or(0);
        let uidvalidity_reset = cursor
            .stored_uidvalidity
            .map(|stored| stored != uidvalidity)
            .unwrap_or(false);
        let start_after = if uidvalidity_reset {
            0
        } else {
            cursor.last_uid
        };

        let query = if start_after == 0 {
            "UID 1:*".to_string()
        } else {
            format!("UID {}:*", start_after.saturating_add(1))
        };
        let mut uids: Vec<u32> = self
            .session
            .uid_search(query.as_str())
            .map_err(|err| BridgeError::Protocol(format!("IMAP UID SEARCH 失败: {err}")))?
            .into_iter()
            .filter(|uid| *uid > start_after)
            .collect();
        uids.sort_unstable();
        if cursor.max_messages > 0 {
            uids.truncate(cursor.max_messages as usize);
        }
        if uids.is_empty() {
            return Ok(FetchBatch {
                uidvalidity,
                uidvalidity_reset,
                messages: Vec::new(),
            });
        }

        let uid_set = uids
            .iter()
            .map(|uid| uid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let fetches = self
            .session
            .uid_fetch(uid_set.as_str(), "(UID BODY.PEEK[])")
            .map_err(|err| BridgeError::Protocol(format!("IMAP UID FETCH 失败: {err}")))?;
        let mut messages = Vec::with_capacity(fetches.len());
        for fetch in fetches.iter() {
            let uid = fetch
                .uid
                .ok_or_else(|| BridgeError::Protocol("UID FETCH 应答缺少 UID".to_string()))?;
            let body = fetch.body().ok_or_else(|| {
                BridgeError::Protocol("UID FETCH 应答缺少 BODY.PEEK[]".to_string())
            })?;
            messages.push(FetchedMessage {
                uid,
                raw_eml: body.to_vec(),
            });
        }
        messages.sort_by_key(|message| message.uid);
        Ok(FetchBatch {
            uidvalidity,
            uidvalidity_reset,
            messages,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    fn serve_mock_imap(listener: TcpListener, recorded: mpsc::Sender<String>) {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        writer
            .write_all(b"* OK [CAPABILITY IMAP4rev1] mock ready\r\n")
            .unwrap();

        let bodies = [
            b"From: a@example.com\r\nSubject: one\r\n\r\nhello one\r\n".to_vec(),
            b"From: b@example.com\r\nSubject: two\r\n\r\nhello two\r\n".to_vec(),
        ];

        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let command = line.trim_end().to_string();
            let _ = recorded.send(command.clone());
            let tag = command
                .split_whitespace()
                .next()
                .unwrap_or("a1")
                .to_string();
            let upper = command.to_ascii_uppercase();
            if upper.contains(" LOGIN ") {
                writer
                    .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                    .unwrap();
            } else if upper.contains(" EXAMINE ") {
                writer
                    .write_all(
                        b"* FLAGS (\\Seen)\r\n* 2 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 777] uidvalidity\r\n* OK [UIDNEXT 12] next\r\n",
                    )
                    .unwrap();
                writer
                    .write_all(format!("{tag} OK [READ-ONLY] EXAMINE completed\r\n").as_bytes())
                    .unwrap();
            } else if upper.contains(" UID SEARCH ") {
                writer.write_all(b"* SEARCH 11 12\r\n").unwrap();
                writer
                    .write_all(format!("{tag} OK SEARCH completed\r\n").as_bytes())
                    .unwrap();
            } else if upper.contains(" UID FETCH ") {
                for (index, body) in bodies.iter().enumerate() {
                    let uid = 11 + index as u32;
                    writer
                        .write_all(
                            format!(
                                "* {} FETCH (UID {} BODY[] {{{}}}\r\n",
                                index + 1,
                                uid,
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .unwrap();
                    writer.write_all(body).unwrap();
                    writer.write_all(b")\r\n").unwrap();
                }
                writer
                    .write_all(format!("{tag} OK FETCH completed\r\n").as_bytes())
                    .unwrap();
            } else if upper.contains(" LOGOUT ") {
                writer.write_all(b"* BYE logging out\r\n").unwrap();
                writer
                    .write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
                    .unwrap();
                break;
            } else {
                writer
                    .write_all(format!("{tag} OK completed\r\n").as_bytes())
                    .unwrap();
            }
            writer.flush().unwrap();
        }
    }

    #[test]
    fn read_only_command_sequence_and_uidvalidity_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let server = thread::spawn(move || serve_mock_imap(listener, tx));

        let stream = TcpStream::connect(address).unwrap();
        let mut client = imap::Client::new(Transport::Plain(stream));
        client.read_greeting().unwrap();
        let session = client.login("user", "pass").unwrap();
        let mut fetcher = ImapFetcher::from_session(session);

        let cursor = FetchCursor {
            folder: "INBOX".to_string(),
            stored_uidvalidity: Some(111),
            last_uid: 99,
            max_messages: 10,
        };
        let batch = fetcher.fetch_since(cursor).unwrap();
        assert!(batch.uidvalidity_reset);
        assert_eq!(batch.uidvalidity, 777);
        assert_eq!(batch.messages.len(), 2);
        assert_eq!(batch.messages[0].uid, 11);
        assert_eq!(batch.messages[1].uid, 12);
        assert!(batch.messages[0].raw_eml.windows(5).any(|w| w == b"hello"));

        drop(fetcher);
        server.join().unwrap();

        let commands: Vec<String> = rx.try_iter().collect();
        let joined = commands.join("\n");
        assert!(joined.contains("EXAMINE"), "缺少 EXAMINE: {joined}");
        assert!(
            joined.contains("UID SEARCH UID 1:*"),
            "UIDVALIDITY 重置后应从 UID 1 拉取: {joined}"
        );
        assert!(
            joined.contains("UID FETCH 11,12 (UID BODY.PEEK[])"),
            "必须使用 BODY.PEEK[]: {joined}"
        );
        assert!(!joined.contains("SELECT"), "严禁 SELECT: {joined}");
        assert!(!joined.contains("STORE"), "严禁 STORE: {joined}");
        assert!(
            !joined.contains("(BODY[])"),
            "严禁 BODY[]（会置 \\Seen）: {joined}"
        );
    }
}
