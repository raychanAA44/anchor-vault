//! 本地 Ollama 探活与脱敏对话推理：仅允许 `127.0.0.1` 回环，零 HTTP crate。
//!
//! 红线：
//! * 永不解析 DNS、永不连接非回环地址；
//! * 唯一底层连接入口 `connect_ollama_loopback` 复用 `local_ollama_loopback_probe` 挂牌，仅使用 `std::net::TcpStream`；
//! * `GET /api/tags` 探活硬预算 `<= 500ms`；`POST /api/chat`（`stream: false`）连接 `<= 2s`、读 `<= 15s`、响应上限 `<= 128 KiB`，且出站前强制经 `airlock::sanitize_outbound` 脱敏；
//! * 任何拒绝连接、超时、垃圾响应、非 200 一律降级本地规则引擎，绝不 panic。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::ipc::{OllamaProbeStatus, ProbeOllamaResponse};

pub const DEFAULT_OLLAMA_PORT: u16 = 11434;
pub const MAX_CHAT_RESPONSE_BYTES: usize = 128 * 1024;
/// 六个内部低危工具的保守体积估算（token），用于 `/api/ps` 上下文告警。
pub const OLLAMA_TOOL_FOOTPRINT_ESTIMATE_TOKENS: u64 = 1536;
/// 上下文安全余量倍数：建议 context_length >= 工具体积估算 × 3。
pub const OLLAMA_TOOL_CONTEXT_HEADROOM_FACTOR: u64 = 3;

const TOTAL_BUDGET: Duration = Duration::from_millis(500);
const CONNECT_BUDGET: Duration = Duration::from_millis(220);
const IO_BUDGET_CAP: Duration = Duration::from_millis(220);
const DEADLINE_HEADROOM: Duration = Duration::from_millis(20);
const MAX_RESPONSE_BYTES: usize = 4096;

const CHAT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CHAT_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const CHAT_READ_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OllamaChatResult {
    pub online: bool,
    pub model: Option<String>,
    pub reply: Option<String>,
    pub redacted_count: u32,
    pub latency_ms: u64,
    pub fallback_reason: Option<String>,
}

/// 探活默认端口 `127.0.0.1:11434`。
pub fn probe_ollama() -> ProbeOllamaResponse {
    probe_ollama_port(DEFAULT_OLLAMA_PORT)
}

/// 控制台统一探活入口别名（语义：默认本地模型路由）。
#[allow(dead_code)]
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

/// 判定模型标识是否为 Ollama 云端路由模型（`:cloud` / `-cloud` / `:cloud/`），用于硬拦截静默出境。
pub fn is_ollama_cloud_model(model_id: &str) -> bool {
    let normalized = model_id.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    normalized.ends_with(":cloud")
        || normalized.contains("-cloud")
        || normalized.contains(":cloud/")
}

/// 唯一本机 Ollama `127.0.0.1` 回环连接入口（复用既有单一白名单挂牌，零 DNS 解析）。
fn connect_ollama_loopback(port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    // 严禁 DNS：直接构造 loopback IPv4 SocketAddr。
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    // # ALLOW_V4_NET: local_ollama_loopback_probe
    TcpStream::connect_timeout(&addr, timeout)
}

/// 经 Airlock 强制脱敏后调用默认端口 `127.0.0.1:11434` 的 `/api/chat`（`stream: false`）。
#[allow(dead_code)]
pub fn chat_ollama_sanitized<S1: AsRef<str>, S2: AsRef<str>>(
    system_context: &str,
    user_prompt: &str,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
    preferred_model: Option<&str>,
) -> OllamaChatResult {
    chat_ollama_sanitized_on_port(
        DEFAULT_OLLAMA_PORT,
        system_context,
        user_prompt,
        active_mail_otps,
        context_secrets,
        preferred_model,
    )
}

/// 经 Airlock 强制脱敏后调用指定本机回环端口的 `/api/chat`（`stream: false`）。
pub fn chat_ollama_sanitized_on_port<S1: AsRef<str>, S2: AsRef<str>>(
    port: u16,
    system_context: &str,
    user_prompt: &str,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
    preferred_model: Option<&str>,
) -> OllamaChatResult {
    let started = Instant::now();
    // 出站前强制 Airlock 过闸：任何密码/私钥/卡号/活跃 OTP 100% 脱敏后才允许进入请求体。
    let sys_res = sanitize_local_prompt_for_ollama(system_context, active_mail_otps, context_secrets);
    let usr_res = sanitize_local_prompt_for_ollama(user_prompt, active_mail_otps, context_secrets);
    let redacted_count = sys_res.redacted_count.saturating_add(usr_res.redacted_count);

    let model = match preferred_model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| discover_first_model_on_port(port))
    {
        Some(m) => m,
        None => {
            return OllamaChatResult {
                online: false,
                model: None,
                reply: None,
                redacted_count,
                latency_ms: started.elapsed().as_millis() as u64,
                fallback_reason: Some("本地 Ollama 未启动或无可用模型".to_string()),
            };
        }
    };

    if is_ollama_cloud_model(&model) {
        return OllamaChatResult {
            online: false,
            model: Some(model),
            reply: None,
            redacted_count,
            latency_ms: started.elapsed().as_millis() as u64,
            fallback_reason: Some(
                "OLLAMA_CLOUD_MODEL_BLOCKED: 检测到 Ollama :cloud 远程路由模型，已硬拦截以防静默出境；请设置 OLLAMA_NO_CLOUD=1 并切换至纯本地量化模型（推荐 Q4_K_M 及以上）。"
                    .to_string(),
            ),
        };
    }

    let body = serde_json::json!({
        "model": model,
        "stream": false,
        "messages": [
            { "role": "system", "content": sys_res.sanitized_text },
            { "role": "user", "content": usr_res.sanitized_text },
        ],
        "options": {
            "num_ctx": crate::core::ai_provider::OLLAMA_TOOL_MIN_NUM_CTX
        }
    })
    .to_string();

    let mut stream = match connect_ollama_loopback(port, CHAT_CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(err) => {
            return OllamaChatResult {
                online: false,
                model: Some(model),
                reply: None,
                redacted_count,
                latency_ms: started.elapsed().as_millis() as u64,
                fallback_reason: Some(format!("连接本地 Ollama 失败: {err}")),
            };
        }
    };

    if stream.set_write_timeout(Some(CHAT_WRITE_TIMEOUT)).is_err()
        || stream.set_read_timeout(Some(CHAT_READ_TIMEOUT)).is_err()
    {
        return OllamaChatResult {
            online: false,
            model: Some(model),
            reply: None,
            redacted_count,
            latency_ms: started.elapsed().as_millis() as u64,
            fallback_reason: Some("配置本地 Ollama 套接字超时失败".to_string()),
        };
    }

    let request = format!(
        "POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    if stream.write_all(request.as_bytes()).is_err() || stream.flush().is_err() {
        return OllamaChatResult {
            online: false,
            model: Some(model),
            reply: None,
            redacted_count,
            latency_ms: started.elapsed().as_millis() as u64,
            fallback_reason: Some("写入本地 Ollama /api/chat 请求失败".to_string()),
        };
    }

    // 读取响应体并执行硬上限 <= 128 KiB（多读 1 字节以检测超限）。
    let hard_cap = MAX_CHAT_RESPONSE_BYTES + 1;
    let mut response = Vec::with_capacity(8192);
    let mut buffer = [0u8; 4096];
    let read_deadline = Instant::now() + CHAT_READ_TIMEOUT;
    loop {
        if response.len() >= hard_cap {
            return OllamaChatResult {
                online: false,
                model: Some(model),
                reply: None,
                redacted_count,
                latency_ms: started.elapsed().as_millis() as u64,
                fallback_reason: Some("本地 Ollama 响应超过 128 KiB 硬上限，已安全降级".to_string()),
            };
        }
        let now = Instant::now();
        if now >= read_deadline {
            return OllamaChatResult {
                online: false,
                model: Some(model),
                reply: None,
                redacted_count,
                latency_ms: started.elapsed().as_millis() as u64,
                fallback_reason: Some("本地 Ollama /api/chat 读取超时（<=15s）".to_string()),
            };
        }
        let remaining_time = (read_deadline - now).max(Duration::from_millis(1));
        if stream.set_read_timeout(Some(remaining_time)).is_err() {
            break;
        }
        let max_chunk = (hard_cap - response.len()).min(buffer.len());
        match stream.read(&mut buffer[..max_chunk]) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&buffer[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return OllamaChatResult {
                    online: false,
                    model: Some(model),
                    reply: None,
                    redacted_count,
                    latency_ms: started.elapsed().as_millis() as u64,
                    fallback_reason: Some("本地 Ollama /api/chat 读取超时（<=15s）".to_string()),
                };
            }
            Err(err) => {
                return OllamaChatResult {
                    online: false,
                    model: Some(model),
                    reply: None,
                    redacted_count,
                    latency_ms: started.elapsed().as_millis() as u64,
                    fallback_reason: Some(format!("读取本地 Ollama 响应失败: {err}")),
                };
            }
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    let Some(val) = parse_http_json_body(&response) else {
        return OllamaChatResult {
            online: false,
            model: Some(model),
            reply: None,
            redacted_count,
            latency_ms,
            fallback_reason: Some("本地 Ollama /api/chat 返回非 200 或非法 JSON".to_string()),
        };
    };

    let reply = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| val.get("response").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match reply {
        Some(text) => OllamaChatResult {
            online: true,
            model: val
                .get("model")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .or(Some(model)),
            reply: Some(text),
            redacted_count,
            latency_ms,
            fallback_reason: None,
        },
        None => OllamaChatResult {
            online: false,
            model: Some(model),
            reply: None,
            redacted_count,
            latency_ms,
            fallback_reason: Some("本地 Ollama /api/chat 未返回有效回复文本".to_string()),
        },
    }
}

fn discover_first_model_on_port(port: u16) -> Option<String> {
    let started = Instant::now();
    let mut stream = connect_ollama_loopback(port, CONNECT_BUDGET).ok()?;
    let remaining = TOTAL_BUDGET
        .saturating_sub(started.elapsed())
        .saturating_sub(DEADLINE_HEADROOM);
    let io_budget = remaining.min(IO_BUDGET_CAP).max(Duration::from_millis(1));
    stream.set_write_timeout(Some(io_budget)).ok()?;
    stream.set_read_timeout(Some(io_budget)).ok()?;
    let request = b"GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream.write_all(request).ok()?;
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
            Ok(n) => {
                let limit = MAX_RESPONSE_BYTES.saturating_sub(response.len());
                response.extend_from_slice(&buffer[..n.min(limit)]);
            }
            Err(_) => break,
        }
    }
    let val = parse_http_json_body(&response)?;
    let models = val.get("models")?.as_array()?;
    models.iter().find_map(|m| {
        m.get("name")
            .or_else(|| m.get("model"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

fn probe_port(port: u16) -> ProbeOllamaResponse {
    let started = Instant::now();
    let endpoint = format!("127.0.0.1:{port}");

    let mut stream = match connect_ollama_loopback(port, CONNECT_BUDGET) {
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

    if is_ollama_tags_response(&response) {
        let deadline = started + TOTAL_BUDGET - DEADLINE_HEADROOM;
        let context_length = fetch_ollama_ps_context_length(port, deadline);
        let latency_ms = started.elapsed().as_millis() as u64;
        let warning_threshold =
            OLLAMA_TOOL_FOOTPRINT_ESTIMATE_TOKENS * OLLAMA_TOOL_CONTEXT_HEADROOM_FACTOR;
        let message = match context_length {
            Some(ctx) if ctx < warning_threshold => format!(
                "本地 Ollama 在线；警告：/api/ps context_length={ctx} 低于建议阈值 {warning_threshold}（工具体积估算 {OLLAMA_TOOL_FOOTPRINT_ESTIMATE_TOKENS} × {OLLAMA_TOOL_CONTEXT_HEADROOM_FACTOR}），工具定义可能被静默截断，建议将 num_ctx 提升至 >=16384"
            ),
            _ => "本地 Ollama 在线，可使用本地模型路由".to_string(),
        };
        ProbeOllamaResponse {
            status: OllamaProbeStatus::Online,
            endpoint,
            latency_ms,
            fallback_mode: "ollama".to_string(),
            message,
        }
    } else {
        let latency_ms = started.elapsed().as_millis() as u64;
        offline(
            endpoint,
            latency_ms,
            "127.0.0.1 响应非 Ollama /api/tags 或非 200，已切换纯本地规则引擎",
        )
    }
}

/// 在剩余 500ms 总预算内读取 `/api/ps` 已加载模型的 `context_length`；任何失败返回 None（不影响在线态）。
fn fetch_ollama_ps_context_length(port: u16, deadline: Instant) -> Option<u64> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let remaining = deadline.saturating_duration_since(now);
    let mut stream = connect_ollama_loopback(port, remaining.min(CONNECT_BUDGET)).ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    let io_budget = deadline
        .saturating_duration_since(Instant::now())
        .min(IO_BUDGET_CAP)
        .max(Duration::from_millis(1));
    stream.set_write_timeout(Some(io_budget)).ok()?;
    stream.set_read_timeout(Some(io_budget)).ok()?;
    let request = b"GET /api/ps HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream.write_all(request).ok()?;
    let _ = stream.flush();
    let mut response = Vec::with_capacity(MAX_RESPONSE_BYTES);
    let mut buffer = [0u8; 1024];
    loop {
        if response.len() >= MAX_RESPONSE_BYTES {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let read_budget = deadline
            .saturating_duration_since(now)
            .min(IO_BUDGET_CAP)
            .max(Duration::from_millis(1));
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
    let value = parse_http_json_body(&response)?;
    if let Some(models) = value.get("models").and_then(|v| v.as_array()) {
        if let Some(ctx) = models
            .iter()
            .find_map(|m| m.get("context_length").and_then(|v| v.as_u64()))
        {
            return Some(ctx);
        }
    }
    value.get("context_length").and_then(|v| v.as_u64())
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
    parse_http_json_body(response)
        .and_then(|value| value.get("models").map(serde_json::Value::is_array))
        .unwrap_or(false)
}

fn parse_http_json_body(response: &[u8]) -> Option<serde_json::Value> {
    let (header_end, separator_len) = find_header_end(response)?;
    let head = &response[..header_end];
    let raw_body = &response[header_end + separator_len..];

    let mut lines = head.split(|byte| *byte == b'\n');
    let status_line = lines.next()?;
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let status_line = std::str::from_utf8(status_line).ok()?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next()?;
    let code = parts.next()?;
    if !version.eq_ignore_ascii_case("HTTP/1.0") && !version.eq_ignore_ascii_case("HTTP/1.1") {
        return None;
    }
    if code != "200" {
        return None;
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
        decode_chunked_body(raw_body)?
    } else if let Some(length) = content_length {
        raw_body.get(..length)?.to_vec()
    } else {
        raw_body.to_vec()
    };

    serde_json::from_slice::<serde_json::Value>(&body).ok()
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

    #[test]
    fn chat_ollama_sanitized_strips_secrets_and_otps_and_parses_reply() {
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if let Some((hdr_end, sep)) = find_header_end(&req_buf) {
                                let hdr_str = String::from_utf8_lossy(&req_buf[..hdr_end]);
                                let cl = hdr_str
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                if req_buf.len() >= hdr_end + sep + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf).to_string();
                if req_str.starts_with("GET /api/tags") {
                    let body = r#"{"models":[{"name":"qwen2.5:7b"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    *captured_clone.lock().unwrap() = req_str;
                    let body = r#"{"model":"qwen2.5:7b","message":{"role":"assistant","content":"已完成脱敏分析，建议隔离分组。"},"done":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let result = chat_ollama_sanitized_on_port(
            port,
            "Vault summary: 3 entities, secret=SuperSecretVault99!",
            "帮我分析密码用MyPass888! 验证码 739204 和卡号 4111 2222 3333 4444",
            &["739204"],
            &["SuperSecretVault99!"],
            None,
        );
        let _ = handle.join();

        assert!(result.online, "expected online: {result:?}");
        assert_eq!(result.model.as_deref(), Some("qwen2.5:7b"));
        assert!(
            result
                .reply
                .as_deref()
                .unwrap_or_default()
                .contains("已完成脱敏分析")
        );
        assert!(result.redacted_count >= 3, "expected redaction: {result:?}");

        let wire = captured.lock().unwrap();
        assert!(wire.starts_with("POST /api/chat"), "wire={wire}");
        let (_, body) = wire.split_once("\r\n\r\n").expect("HTTP wire body");
        let body_json: serde_json::Value = serde_json::from_str(body).expect("JSON body");
        let num_ctx = body_json["options"]["num_ctx"].as_u64().unwrap_or(0);
        assert!(
            num_ctx >= u64::from(crate::core::ai_provider::OLLAMA_TOOL_MIN_NUM_CTX),
            "chat request must set options.num_ctx >= 16384, got {num_ctx}"
        );
        assert!(!wire.contains("SuperSecretVault99!"), "leaked context secret!");
        assert!(!wire.contains("MyPass888!"), "leaked password!");
        assert!(!wire.contains("739204"), "leaked active mail OTP!");
        assert!(!wire.contains("4111 2222"), "leaked PAN!");
    }

    #[test]
    fn chat_ollama_sanitized_degrades_gracefully_on_offline_and_oversized() {
        // 1. Offline closed port
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let offline_res = chat_ollama_sanitized_on_port(
            closed_port,
            "summary",
            "hello",
            &[] as &[&str],
            &[] as &[&str],
            Some("qwen2.5:7b"),
        );
        assert!(!offline_res.online);
        assert!(offline_res.reply.is_none());
        assert!(offline_res.fallback_reason.is_some());

        // 2. Oversized > 128 KiB response
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let big_port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 2048];
                let _ = stream.read(&mut req);
                let huge = "A".repeat(MAX_CHAT_RESPONSE_BYTES + 4096);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    huge.len(),
                    huge
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        let big_res = chat_ollama_sanitized_on_port(
            big_port,
            "summary",
            "hello",
            &[] as &[&str],
            &[] as &[&str],
            Some("qwen2.5:7b"),
        );
        let _ = handle.join();
        assert!(!big_res.online);
        assert!(big_res
            .fallback_reason
            .as_deref()
            .unwrap_or_default()
            .contains("128 KiB"));
    }

    #[test]
    fn is_ollama_cloud_model_detects_cloud_and_allows_local() {
        for blocked in [
            "qwen3:32b-cloud",
            "llama3:cloud",
            "deepseek-r1:cloud",
            "  DEEPSEEK-R1:CLOUD  ",
            "vendor/model:cloud/latest",
        ] {
            assert!(
                is_ollama_cloud_model(blocked),
                "expected cloud model to be blocked: {blocked}"
            );
        }
        for allowed in ["gemma4:27b-q4_k_m", "qwen3.5:9b", "qwen2.5:7b", "", "   "] {
            assert!(
                !is_ollama_cloud_model(allowed),
                "expected local model to be allowed: {allowed}"
            );
        }
    }

    #[test]
    fn chat_ollama_sanitized_blocks_cloud_model_before_tcp() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let res = chat_ollama_sanitized_on_port(
            port,
            "summary",
            "hello",
            &[] as &[&str],
            &[] as &[&str],
            Some("qwen3:32b-cloud"),
        );
        assert!(!res.online);
        assert!(res.reply.is_none());
        let reason = res.fallback_reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("OLLAMA_CLOUD_MODEL_BLOCKED"),
            "unexpected reason: {reason}"
        );
        assert!(
            reason.contains("OLLAMA_NO_CLOUD=1"),
            "expected OLLAMA_NO_CLOUD=1 guidance: {reason}"
        );
    }

    fn spawn_tags_then_ps_listener(
        tags_response: &'static str,
        ps_response: Option<&'static str>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for index in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request);
                if index == 0 {
                    let _ = stream.write_all(tags_response.as_bytes());
                } else if let Some(ps) = ps_response {
                    let _ = stream.write_all(ps.as_bytes());
                }
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        (port, handle)
    }

    #[test]
    fn probe_ollama_ps_low_context_warns_without_losing_online_status() {
        let tags = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{\"models\":[{\"name\":\"qwen3:8b\"}]}";
        let ps = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 54\r\n\r\n{\"models\":[{\"name\":\"qwen3:8b\",\"context_length\":2048}]}";
        let (port, handle) = spawn_tags_then_ps_listener(tags, Some(ps));
        let started = Instant::now();
        let probe = probe_ollama_port(port);
        let elapsed = started.elapsed();
        let _ = handle.join();
        assert_eq!(probe.status, OllamaProbeStatus::Online);
        assert_eq!(probe.fallback_mode, "ollama");
        assert!(
            probe.message.contains("context_length=2048"),
            "expected non-blocking context warning, got: {}",
            probe.message
        );
        assert!(probe.message.contains("16384"));
        assert!(
            elapsed <= Duration::from_millis(560),
            "probe with /api/ps must stay within 500ms budget, actual {elapsed:?}"
        );
    }

    #[test]
    fn probe_ollama_ps_high_or_missing_context_never_reports_offline() {
        let tags = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{\"models\":[{\"name\":\"qwen3:8b\"}]}";
        let ps_high = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"models\":[{\"name\":\"qwen3:8b\",\"context_length\":32768}]}";
        let (port, handle) = spawn_tags_then_ps_listener(tags, Some(ps_high));
        let probe = probe_ollama_port(port);
        let _ = handle.join();
        assert_eq!(probe.status, OllamaProbeStatus::Online);
        assert!(!probe.message.contains("警告"), "unexpected warning: {}", probe.message);

        // /api/ps 连接失败/无响应不得误报离线。
        let (port, handle) = spawn_tags_then_ps_listener(tags, None);
        let probe = probe_ollama_port(port);
        let _ = handle.join();
        assert_eq!(probe.status, OllamaProbeStatus::Online);
        assert!(!probe.message.contains("警告"), "unexpected warning: {}", probe.message);
    }
}
