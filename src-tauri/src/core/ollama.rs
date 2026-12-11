//! 本地 Ollama 探活：仅允许 `127.0.0.1` 回环，硬预算 `<= 500ms`，零 HTTP crate。
//!
//! 红线：
//! * 永不解析 DNS、永不连接非回环地址；
//! * 只使用 `std::net::TcpStream` 发送最小 `GET /api/tags`；
//! * 任何拒绝连接、超时、垃圾响应、非 200 一律降级本地规则引擎，绝不 panic。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::ipc::{OllamaProbeStatus, ProbeOllamaResponse};

pub const DEFAULT_OLLAMA_PORT: u16 = 11434;

const TOTAL_BUDGET: Duration = Duration::from_millis(500);
const CONNECT_BUDGET: Duration = Duration::from_millis(220);
const IO_BUDGET_CAP: Duration = Duration::from_millis(220);
const DEADLINE_HEADROOM: Duration = Duration::from_millis(20);
const MAX_RESPONSE_BYTES: usize = 4096;

/// 探活默认端口 `127.0.0.1:11434`。
pub fn probe_ollama() -> ProbeOllamaResponse {
    probe_ollama_port(DEFAULT_OLLAMA_PORT)
}

/// 控制台统一探活入口别名（语义：默认本地模型路由）。
pub fn probe_default() -> ProbeOllamaResponse {
    probe_ollama()
}

/// 探活指定回环端口；仅用于单元测试或显式自定义本地端口。
pub fn probe_ollama_port(port: u16) -> ProbeOllamaResponse {
    probe_port(port)
}

/// 组装本地 Ollama 外发推理提示词前的强制脱敏气闸入口（Wave R2 仅发送静态 `/api/tags` 探活，
/// 任何后续本地推理载荷均须经本函数调用 `local_engine::airlock::sanitize_outbound`，严禁旁路）。
pub fn sanitize_local_prompt_for_ollama<S1: AsRef<str>, S2: AsRef<str>>(
    prompt: &str,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
) -> crate::local_engine::airlock::AirlockSanitizeResult {
    crate::local_engine::airlock::sanitize_outbound(prompt, active_mail_otps, context_secrets)
}

fn probe_port(port: u16) -> ProbeOllamaResponse {
    let started = Instant::now();
    let endpoint = format!("127.0.0.1:{port}");
    // 严禁 DNS：直接构造 loopback IPv4 SocketAddr。
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    // # ALLOW_V4_NET: local_ollama_loopback_probe
    let mut stream = match TcpStream::connect_timeout(&addr, CONNECT_BUDGET) {
        Ok(stream) => stream,
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let message = if err.kind() == std::io::ErrorKind::TimedOut {
                "本地 Ollama 探活超时（<=500ms），已切换纯本地规则引擎"
            } else {
                "本地 Ollama 未启动或拒绝连接，已切换纯本地规则引擎"
            };
            return offline(endpoint, latency_ms, message);
        }
    };

    let remaining = TOTAL_BUDGET
        .saturating_sub(started.elapsed())
        .saturating_sub(DEADLINE_HEADROOM);
    let io_budget = remaining.min(IO_BUDGET_CAP).max(Duration::from_millis(1));
    if stream.set_write_timeout(Some(io_budget)).is_err()
        || stream.set_read_timeout(Some(io_budget)).is_err()
    {
        return offline(
            endpoint,
            started.elapsed().as_millis() as u64,
            "本地 Ollama 套接字超时配置失败，已切换纯本地规则引擎",
        );
    }

    let request =
        b"GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request).is_err() {
        return offline(
            endpoint,
            started.elapsed().as_millis() as u64,
            "本地 Ollama 写入探活请求失败，已切换纯本地规则引擎",
        );
    }

    let mut response = Vec::with_capacity(MAX_RESPONSE_BYTES);
    let deadline = started + TOTAL_BUDGET - DEADLINE_HEADROOM;
    let mut buffer = [0u8; 1024];
    loop {
        if response.len() >= MAX_RESPONSE_BYTES {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let read_budget = (deadline - now).min(IO_BUDGET_CAP).max(Duration::from_millis(1));
        if stream.set_read_timeout(Some(read_budget)).is_err() {
            break;
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                let limit = MAX_RESPONSE_BYTES.saturating_sub(response.len());
                response.extend_from_slice(&buffer[..count.min(limit)]);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    if is_ollama_tags_response(&response) {
        ProbeOllamaResponse {
            status: OllamaProbeStatus::Online,
            endpoint,
            latency_ms,
            fallback_mode: "ollama".to_string(),
            message: "本地 Ollama 在线，可使用本地模型路由".to_string(),
        }
    } else {
        offline(
            endpoint,
            latency_ms,
            "127.0.0.1 响应非 Ollama /api/tags 或非 200，已切换纯本地规则引擎",
        )
    }
}

fn offline(endpoint: String, latency_ms: u64, message: &str) -> ProbeOllamaResponse {
    ProbeOllamaResponse {
        status: OllamaProbeStatus::Offline,
        endpoint,
        latency_ms,
        fallback_mode: "local_rules".to_string(),
        message: message.to_string(),
    }
}

fn is_ollama_tags_response(response: &[u8]) -> bool {
    let Some((header_end, separator_len)) = find_header_end(response) else {
        return false;
    };
    let head = &response[..header_end];
    let raw_body = &response[header_end + separator_len..];

    let mut lines = head.split(|byte| *byte == b'\n');
    let Some(status_line) = lines.next() else {
        return false;
    };
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let Ok(status_line) = std::str::from_utf8(status_line) else {
        return false;
    };
    let mut parts = status_line.split_ascii_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    if !version.eq_ignore_ascii_case("HTTP/1.0") && !version.eq_ignore_ascii_case("HTTP/1.1") {
        return false;
    }
    if code != "200" {
        return false;
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(&line[..colon]) else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(&line[colon + 1..]) else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding"
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }

    let body = if chunked {
        let Some(decoded) = decode_chunked_body(raw_body) else {
            return false;
        };
        decoded
    } else if let Some(length) = content_length {
        let Some(body) = raw_body.get(..length) else {
            return false;
        };
        body.to_vec()
    } else {
        raw_body.to_vec()
    };

    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return false;
    };
    value.get("models").is_some_and(serde_json::Value::is_array)
}

fn find_header_end(response: &[u8]) -> Option<(usize, usize)> {
    response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| (index, 4))
        .or_else(|| {
            response
                .windows(2)
                .position(|window| window == b"\n\n")
                .map(|index| (index, 2))
        })
}

fn decode_chunked_body(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|window| window == b"\r\n")?;
        let size_line = std::str::from_utf8(&data[..line_end]).ok()?;
        let size_text = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        if &data[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_listener(response: Option<&'static [u8]>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                if let Some(bytes) = response {
                    // 先读完请求再写响应，避免 Windows 因未读入站数据在 close 时发 RST 截断响应。
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request);
                    let _ = stream.write_all(bytes);
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                } else {
                    // 接受连接后保持静默，模拟非 Ollama 监听器。
                    thread::sleep(Duration::from_millis(650));
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn silent_tcp_listener_falls_back_offline_within_budget() {
        let (port, handle) = spawn_listener(None);
        let started = Instant::now();
        let probe = probe_ollama_port(port);
        let elapsed = started.elapsed();
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        assert_eq!(probe.fallback_mode, "local_rules");
        assert_eq!(probe.endpoint, format!("127.0.0.1:{port}"));
        assert!(
            elapsed <= Duration::from_millis(560),
            "探活必须 <=500ms 预算（含调度余量），实际 {elapsed:?}"
        );
        assert!(probe.latency_ms <= 560);
        let _ = handle.join();
    }

    #[test]
    fn garbage_and_non_200_responses_are_offline() {
        let (port, handle) = spawn_listener(Some(b"HELLO NOT HTTP\r\n\r\n"));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        let _ = handle.join();

        let (port, handle) =
            spawn_listener(Some(b"HTTP/1.1 500 Internal Server Error\r\n\r\n{\"models\":[]}"));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        let _ = handle.join();
    }

    #[test]
    fn ordinary_http_200_without_ollama_tags_json_is_offline() {
        let (port, handle) = spawn_listener(Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\n\r\n<html><body>hello</body></html>",
        ));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        let _ = handle.join();

        let (port, handle) = spawn_listener(Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"foo\":[]}\n\n",
        ));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        let _ = handle.join();

        let (port, handle) = spawn_listener(Some(
            b"HTTP/1.1 2000 Not Found\r\nContent-Length: 14\r\n\r\n{\"models\":[]}\n\n",
        ));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        let _ = handle.join();
    }

    #[test]
    fn chunked_ollama_tags_json_is_online() {
        let (port, handle) = spawn_listener(Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
              7\r\n{\"model\r\n6\r\ns\":[]}\r\n0\r\n\r\n",
        ));
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Online);
        let _ = handle.join();
    }

    #[test]
    fn valid_ollama_tags_response_is_online() {
        let (port, handle) = spawn_listener(Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"models\":[]}",
        ));
        let probe = probe_ollama_port(port);
        assert_eq!(
            probe.status,
            OllamaProbeStatus::Online,
            "latency={}ms message={}",
            probe.latency_ms,
            probe.message
        );
        assert_eq!(probe.fallback_mode, "ollama");
        assert_eq!(probe.endpoint, format!("127.0.0.1:{port}"));
        let _ = handle.join();
    }

    #[test]
    fn closed_loopback_port_is_offline_and_never_panics() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let probe = probe_ollama_port(port);
        assert_eq!(probe.status, OllamaProbeStatus::Offline);
        assert_eq!(probe.fallback_mode, "local_rules");
    }
}
