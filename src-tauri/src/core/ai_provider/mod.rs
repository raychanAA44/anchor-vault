//! Wave R4-8 · 统一 AI Provider 引擎（L1 本地回环 + L2 外接 BYOK 多协议兼容 + 反 SSRF + 代理 + Token 预算 + Airlock）。
//!
//! 安全钢线：
//! 1. 全模块唯一出网口 `connect_ai_tcp`，严格挂牌单点白名单 `ai_provider_https_client`（零重型 HTTP 库，纯同步 `TcpStream` + `native-tls 0.2`）；
//! 2. 强制 HTTPS：仅 `ollama_native` 允许本机 `127.0.0.1` / `localhost`（L1 回环）；L2 协议（`openai_compat` / `anthropic` / `gemini`）强制公网 `https://` 并复用 `crate::core::net_probe` 反 SSRF 校验；
//! 3. 支持 `direct` 直连与显式 `http_connect` 代理隧道（CONNECT 握手后升级 TLS，SNI 传目标 host）；
//! 4. 凭据自引用：仅按 `credential_entity_id` 在运行时从 `ColdStore` 瞬时解密至 `Zeroizing<String>`，注入请求头后即刻清零，审计仅落库 12 位 SHA-256 指纹；
//! 5. 全防窥态（`V6MaskingMode::Full`）强制阻断所有 L2 出境请求并返回 `PRIVACY_MASK_BLOCKED`，L1 本地回环放行；
//! 6. 每日 Token 软上限护栏：`daily_token_limit > 0` 且当日消耗达上限时拦截并写入 `budget_exceeded` Trace。

pub mod airlock_session;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use native_tls::TlsConnector;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::entities::SecretKind;
use crate::core::mcp_server::{blind_exec, compute_credential_sha256_12};
use crate::core::net_probe;
use crate::core::storage::sqlcipher::repo::ai_provider::{self as repo_ai, NewAiTrace};
use crate::ipc::{
    AiProviderDto, AiProviderProtocol, AiProxyMode, IpcError, IpcErrorCode, TestAiProviderResponse,
};
use crate::local_engine::airlock;
use crate::runtime::VaultSession;

pub const MAX_AI_RESPONSE_BYTES: usize = 256 * 1024;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAiEndpoint {
    pub is_tls: bool,
    pub is_loopback: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

#[derive(Debug, Clone)]
pub struct AiChatResponse {
    pub text: String,
    pub model_id: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub latency_ms: u64,
    pub cred_sha256_prefix: Option<String>,
    pub airlock_redacted_count: u32,
    pub route_tier: String,
    pub sanitized_prompt: String,
}

/// 阶段 1（短持锁）预备完成后的出网载体；`wire` 保持私有并在阶段 2 消费后立即清零。
pub struct PreparedAiInvocation {
    pub provider: AiProviderDto,
    pub endpoint: ParsedAiEndpoint,
    pub route_tier: &'static str,
    pub session_id: Option<String>,
    pub cred_sha256_prefix: Option<String>,
    pub airlock_redacted_count: u32,
    pub sanitized_prompt: String,
    pub timeout: Duration,
    wire: Zeroizing<String>,
}

/// 阶段 2（无锁出网）完成后的执行结果，交由阶段 3 重获短锁写入 Trace。
#[derive(Debug)]
pub struct ExecutedAiInvocation {
    pub provider: AiProviderDto,
    pub route_tier: &'static str,
    pub session_id: Option<String>,
    pub cred_sha256_prefix: Option<String>,
    pub airlock_redacted_count: u32,
    pub sanitized_prompt: String,
    pub latency_ms: u64,
    pub outcome: Result<(String, u64, u64, u64), IpcError>,
}

/// 判断 Provider 是否属于 L1 本地回环（仅 `ollama_native` 且目标主机为 `127.0.0.1`/`localhost`/`::1`）。
pub fn is_l1_loopback_provider(protocol: AiProviderProtocol, base_url: &str) -> bool {
    if protocol != AiProviderProtocol::OllamaNative {
        return false;
    }
    parse_and_validate_endpoint(protocol, base_url)
        .map(|ep| ep.is_loopback)
        .unwrap_or(false)
}

/// 严格解析并校验 AI Provider 的 `base_url`：
/// - `ollama_native`：仅允许 `http://` 或 `https://` 指向 `127.0.0.1` / `localhost` / `[::1]`（纯本机回环）；
/// - `openai_compat` / `anthropic` / `gemini`：强制 `https://` 并复用 `net_probe::validate_public_https_url` 反 SSRF。
pub fn parse_and_validate_endpoint(
    protocol: AiProviderProtocol,
    raw_url: &str,
) -> Result<ParsedAiEndpoint, IpcError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(IpcError::validation_failed(
            "AI Provider Base URL 不能为空且长度不得超过 512",
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(IpcError::validation_failed("Base URL 包含非法空白或控制字符"));
    }

    if protocol == AiProviderProtocol::OllamaNative {
        let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else {
            return Err(IpcError::validation_failed(
                "Ollama 本地 Provider 仅支持 http:// 或 https:// 回环地址",
            ));
        };
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(IpcError::validation_failed("Ollama 回环地址格式无效"));
        }
        let default_port = if is_tls { 443 } else { 11434 };
        let (host, port) = split_host_port(authority, default_port)?;
        let lower = host.to_ascii_lowercase();
        let is_loopback = lower == "localhost"
            || lower
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !is_loopback {
            return Err(IpcError::validation_failed(
                "SSRF 防护：ollama_native 仅允许连接本机回环 (127.0.0.1 / localhost / ::1)",
            ));
        }
        return Ok(ParsedAiEndpoint {
            is_tls,
            is_loopback: true,
            host,
            port,
            base_path,
        });
    }

    // L2 外接 BYOK 协议：强制公网 https:// + net_probe 反 SSRF
    let parsed = net_probe::validate_public_https_url(trimmed)?;
    let base_path = parsed
        .path_and_query
        .split('?')
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    Ok(ParsedAiEndpoint {
        is_tls: true,
        is_loopback: false,
        host: parsed.host,
        port: parsed.port,
        base_path,
    })
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), IpcError> {
    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| IpcError::validation_failed("IPv6 主机格式无效"))?;
        let inner = &authority[1..close];
        let after = &authority[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| IpcError::validation_failed("端口无效"))?
        } else {
            return Err(IpcError::validation_failed("IPv6 主机端口格式无效"));
        };
        Ok((inner.to_string(), port))
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| IpcError::validation_failed("端口无效"))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn parse_proxy_socket_addrs(proxy_url: &str) -> Result<Vec<SocketAddr>, IpcError> {
    let trimmed = proxy_url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(IpcError::validation_failed("代理地址无效或包含禁止的明文认证段"));
    }
    let (host, port) = split_host_port(authority, 8080)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| IpcError::storage(format!("代理主机解析失败: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(IpcError::storage("代理主机未解析到任何 IP 地址"));
    }
    Ok(addrs)
}

/// 唯一 AI Provider TCP 出网连接出口（严格单点白名单挂牌）。
fn connect_ai_tcp(addr: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    // # ALLOW_V4_NET: ai_provider_https_client
    TcpStream::connect_timeout(&addr, timeout)
}

/// 校验 `ollama_native` 模型标识：硬拦截 `:cloud` / `-cloud` 远程路由模型，防止本机回环静默转云。
pub fn assert_ollama_model_is_local(
    protocol: AiProviderProtocol,
    model_id: &str,
    fast_model_id: Option<&str>,
) -> Result<(), IpcError> {
    if protocol != AiProviderProtocol::OllamaNative {
        return Ok(());
    }
    let blocked = if crate::ollama::is_ollama_cloud_model(model_id) {
        Some(model_id.trim())
    } else {
        fast_model_id
            .map(str::trim)
            .filter(|m| !m.is_empty() && crate::ollama::is_ollama_cloud_model(m))
    };
    if let Some(bad_model) = blocked {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!(
                "检测到 Ollama 云端路由模型 `{bad_model}`，已硬拦截以防静默出境；请设置 OLLAMA_NO_CLOUD=1 并改用纯本地量化模型（推荐 Q4_K_M 及以上）"
            ),
            detail: Some("OLLAMA_CLOUD_MODEL_BLOCKED".to_string()),
        });
    }
    Ok(())
}

/// 统一校验 AI Provider 端点与本地模型策略（供配置保存/探活/推理复用）。
#[allow(dead_code)]
pub fn validate_provider_config(
    protocol: AiProviderProtocol,
    base_url: &str,
    model_id: &str,
    fast_model_id: Option<&str>,
) -> Result<ParsedAiEndpoint, IpcError> {
    assert_ollama_model_is_local(protocol, model_id, fast_model_id)?;
    parse_and_validate_endpoint(protocol, base_url)
}

/// 全防窥态校验：L2 出境请求必须被 `PRIVACY_MASK_BLOCKED` 阻断；L1 回环放行。
pub fn assert_privacy_mask_allows_provider(
    protocol: AiProviderProtocol,
    base_url: &str,
) -> Result<(), IpcError> {
    if is_l1_loopback_provider(protocol, base_url) {
        return Ok(());
    }
    if crate::commands_ch02::current_masking_mode() == crate::commands_ch02::V6MaskingMode::Full {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "全防窥遮蔽态下已强制阻断 L2 外部 AI 出境请求（本地 L1 回环仍可用）"
                .to_string(),
            detail: Some("PRIVACY_MASK_BLOCKED".to_string()),
        });
    }
    Ok(())
}

/// 判断模型 ID 是否为 Step-5 系列（兼容官方 `step-5` 与聚合前缀 `step/step-5`）。
pub fn is_step5_model(model_id: &str) -> bool {
    let normalized = model_id.trim().to_ascii_lowercase();
    let tail = normalized.rsplit('/').next().unwrap_or(normalized.as_str());
    tail == "step-5"
        || tail == "step5"
        || tail.starts_with("step-5-")
        || tail.starts_with("step-5.")
}

/// 当未绑定金库凭据且目标为 Step-5 模型或 StepFun 端点时，允许从进程环境变量 `STEP_API_KEY` 只读回退。
/// 密钥仅驻留 `Zeroizing<String>` 并在构造报文后立刻清零，绝不写入数据库、前端或代码仓。
pub fn resolve_step5_env_credential(
    model_id: &str,
    host: &str,
) -> Option<(Zeroizing<String>, String)> {
    let host_lc = host.trim().to_ascii_lowercase();
    if !is_step5_model(model_id) && host_lc != "api.stepfun.ai" {
        return None;
    }
    let raw = std::env::var("STEP_API_KEY").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let secret = Zeroizing::new(trimmed.to_string());
    let fp = compute_credential_sha256_12(secret.as_str());
    Some((secret, fp))
}

/// 从 Vault ColdStore 按 `credential_entity_id` 瞬时解密 API Key（依次尝试 ApiKey -> OauthToken -> Password）。
pub fn resolve_provider_credential(
    session: &VaultSession,
    credential_entity_id: Option<&str>,
) -> Result<(Option<Zeroizing<String>>, Option<String>), IpcError> {
    let Some(entity_id) = credential_entity_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    for kind in [SecretKind::ApiKey, SecretKind::OauthToken, SecretKind::Password] {
        if let Ok(secret) = blind_exec::resolve_entity_secret_for_blind_exec(
            &session.db,
            &session.cold,
            entity_id,
            &kind,
        ) {
            let fp = compute_credential_sha256_12(secret.as_str());
            return Ok((Some(secret), Some(fp)));
        }
    }
    Err(IpcError::not_found(format!(
        "无法从关联凭据实体 {entity_id} 解析有效 API Key / Token"
    )))
}

/// 构造 4 协议 HTTP/1.1 POST 报文（含目标路径、必要认证头与 JSON 请求体）。
pub fn build_protocol_http_request(
    protocol: AiProviderProtocol,
    host: &str,
    port: u16,
    base_path: &str,
    model_id: &str,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
    api_key: Option<&str>,
) -> Result<Zeroizing<String>, IpcError> {
    assert_ollama_model_is_local(protocol, model_id, None)?;
    let (path, body_json, extra_headers) = match protocol {
        AiProviderProtocol::OllamaNative => {
            let p = if base_path.is_empty() {
                "/api/chat".to_string()
            } else {
                format!("{base_path}/api/chat")
            };
            let body = json!({
                "model": model_id,
                "stream": false,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ],
                "options": { "num_predict": max_tokens }
            });
            (p, body, String::new())
        }
        AiProviderProtocol::OpenaiCompat => {
            let p = if base_path.is_empty() {
                "/v1/chat/completions".to_string()
            } else if base_path.ends_with("/chat/completions") {
                base_path.to_string()
            } else {
                format!("{base_path}/chat/completions")
            };
            let mut body = json!({
                "model": model_id,
                "stream": false,
                "max_tokens": max_tokens,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });
            if is_step5_model(model_id) {
                body["reasoning_effort"] = json!("low");
            }
            let auth = api_key
                .filter(|k| !k.is_empty())
                .map(|k| format!("Authorization: Bearer {k}\r\n"))
                .unwrap_or_default();
            (p, body, auth)
        }
        AiProviderProtocol::Anthropic => {
            let p = if base_path.is_empty() {
                "/v1/messages".to_string()
            } else if base_path.ends_with("/messages") {
                base_path.to_string()
            } else {
                format!("{base_path}/messages")
            };
            let body = json!({
                "model": model_id,
                "max_tokens": max_tokens,
                "system": system_prompt,
                "messages": [
                    { "role": "user", "content": user_prompt }
                ]
            });
            let mut hdr = String::from("anthropic-version: 2023-06-01\r\n");
            if let Some(k) = api_key.filter(|k| !k.is_empty()) {
                hdr.push_str(&format!("x-api-key: {k}\r\n"));
            }
            (p, body, hdr)
        }
        AiProviderProtocol::Gemini => {
            let prefix = if base_path.is_empty() {
                "/v1beta".to_string()
            } else {
                base_path.to_string()
            };
            let p = format!("{prefix}/models/{model_id}:generateContent");
            let body = json!({
                "system_instruction": {
                    "parts": [{ "text": system_prompt }]
                },
                "contents": [
                    { "role": "user", "parts": [{ "text": user_prompt }] }
                ],
                "generationConfig": {
                    "maxOutputTokens": max_tokens
                }
            });
            let auth = api_key
                .filter(|k| !k.is_empty())
                .map(|k| format!("x-goog-api-key: {k}\r\n"))
                .unwrap_or_default();
            (p, body, auth)
        }
    };

    let body_str = serde_json::to_string(&body_json)
        .map_err(|e| IpcError::storage(format!("序列化 AI 请求体失败: {e}")))?;
    let host_hdr = if port == 443 || port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: AnchorVault-AiProvider/1.0\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         {extra_headers}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body_str}",
        body_str.len()
    );
    Ok(Zeroizing::new(req))
}

/// 解析 4 协议 JSON 响应，提取 `(reply_text, prompt_tokens, completion_tokens, total_tokens)`。
pub fn parse_protocol_response(
    protocol: AiProviderProtocol,
    raw_http: &[u8],
) -> Result<(String, u64, u64, u64), IpcError> {
    let header_end = raw_http
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IpcError::storage("AI Provider 响应缺少 HTTP 头部边界"))?;
    let header_text = std::str::from_utf8(&raw_http[..header_end])
        .map_err(|_| IpcError::storage("AI Provider 响应头非 UTF-8"))?;
    let status_line = header_text.lines().next().unwrap_or_default();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(IpcError::storage(format!(
            "AI Provider 返回非 2xx 状态码: HTTP {status_code}"
        )));
    }

    let is_chunked = header_text.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw_http[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    let val: Value = serde_json::from_slice(&body_bytes)
        .map_err(|e| IpcError::storage(format!("解析 AI Provider JSON 响应失败: {e}")))?;

    match protocol {
        AiProviderProtocol::OllamaNative => {
            let text = val
                .pointer("/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let pt = val.get("prompt_eval_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let ct = val.get("eval_count").and_then(|v| v.as_u64()).unwrap_or(0);
            if text.is_empty() {
                return Err(IpcError::storage("Ollama 返回空回复"));
            }
            Ok((text, pt, ct, pt.saturating_add(ct)))
        }
        AiProviderProtocol::OpenaiCompat => {
            let text = val
                .pointer("/choices/0/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let pt = val.pointer("/usage/prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            let ct = val.pointer("/usage/completion_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            let tt = val
                .pointer("/usage/total_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| pt.saturating_add(ct));
            if text.is_empty() {
                return Err(IpcError::storage("OpenAI 兼容接口返回空回复"));
            }
            Ok((text, pt, ct, tt))
        }
        AiProviderProtocol::Anthropic => {
            let text = val
                .pointer("/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let pt = val.pointer("/usage/input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            let ct = val.pointer("/usage/output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            if text.is_empty() {
                return Err(IpcError::storage("Anthropic 接口返回空回复"));
            }
            Ok((text, pt, ct, pt.saturating_add(ct)))
        }
        AiProviderProtocol::Gemini => {
            let text = val
                .pointer("/candidates/0/content/parts/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let pt = val
                .pointer("/usageMetadata/promptTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let ct = val
                .pointer("/usageMetadata/candidatesTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let tt = val
                .pointer("/usageMetadata/totalTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| pt.saturating_add(ct));
            if text.is_empty() {
                return Err(IpcError::storage("Gemini 接口返回空回复"));
            }
            Ok((text, pt, ct, tt))
        }
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, IpcError> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&rest[..pos])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| IpcError::storage("Chunked 响应长度解析失败"))?;
        rest = &rest[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if rest.len() < chunk_len {
            return Err(IpcError::storage("Chunked 响应截断"));
        }
        out.extend_from_slice(&rest[..chunk_len]);
        if out.len() > MAX_AI_RESPONSE_BYTES {
            return Err(IpcError::validation_failed("AI Provider 响应超过 256 KiB 上限"));
        }
        rest = rest.get(chunk_len + 2..).unwrap_or(&[]);
    }
    Ok(out)
}

fn read_bounded_response<R: Read>(reader: &mut R) -> Result<Vec<u8>, IpcError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_AI_RESPONSE_BYTES {
                    return Err(IpcError::validation_failed(
                        "AI Provider 响应超过 256 KiB 硬上限，已中止读取",
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::storage(format!("读取 AI Provider 响应失败: {e}"))),
        }
    }
    Ok(buf)
}

fn perform_http_connect_handshake(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<(), IpcError> {
    let connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream
        .write_all(connect_req.as_bytes())
        .map_err(|e| IpcError::storage(format!("发送 HTTP CONNECT 代理握手失败: {e}")))?;
    let mut hdr = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while hdr.len() < 4096 {
        let n = stream
            .read(&mut byte)
            .map_err(|e| IpcError::storage(format!("读取 HTTP CONNECT 代理响应失败: {e}")))?;
        if n == 0 {
            break;
        }
        hdr.push(byte[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&hdr);
    let status_line = text.lines().next().unwrap_or_default();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(IpcError::storage(format!(
            "HTTP CONNECT 代理隧道建立失败: {status_line}"
        )));
    }
    Ok(())
}

fn send_ai_http_request(
    endpoint: &ParsedAiEndpoint,
    proxy_mode: AiProxyMode,
    proxy_url: Option<&str>,
    timeout: Duration,
    request_wire: &Zeroizing<String>,
) -> Result<Vec<u8>, IpcError> {
    let tcp = if proxy_mode == AiProxyMode::HttpConnect && !endpoint.is_loopback {
        let p_url = proxy_url
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| IpcError::validation_failed("缺少 HTTP CONNECT 代理地址"))?;
        let addrs = parse_proxy_socket_addrs(p_url)?;
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            match connect_ai_tcp(addr, timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut s = connected.ok_or_else(|| {
            IpcError::storage(format!(
                "连接 HTTP CONNECT 代理失败: {}",
                last_err.map(|e| e.to_string()).unwrap_or_default()
            ))
        })?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        perform_http_connect_handshake(&mut s, &endpoint.host, endpoint.port)?;
        s
    } else if endpoint.is_loopback {
        let addrs: Vec<SocketAddr> = (endpoint.host.as_str(), endpoint.port)
            .to_socket_addrs()
            .map_err(|e| IpcError::storage(format!("解析本机回环地址失败: {e}")))?
            .filter(|a| a.ip().is_loopback())
            .collect();
        let addr = addrs
            .into_iter()
            .next()
            .ok_or_else(|| IpcError::validation_failed("无法解析本机回环地址"))?;
        let s = connect_ai_tcp(addr, timeout)
            .map_err(|e| IpcError::storage(format!("连接本地回环模型失败: {e}")))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        s
    } else {
        // 公网直连：逐一执行反 SSRF 校验并直连已验证 IP（杜绝 DNS 重绑定）
        let probe_url = net_probe::ParsedPublicHttpsUrl {
            normalized_url: format!("https://{}:{}", endpoint.host, endpoint.port),
            host: endpoint.host.clone(),
            port: endpoint.port,
            path_and_query: "/".to_string(),
        };
        let addrs = net_probe::resolve_public_socket_addrs(&probe_url)?;
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            if net_probe::is_forbidden_ip(addr.ip()) {
                return Err(IpcError::validation_failed("SSRF 防护已拦截内部 IP 连接"));
            }
            match connect_ai_tcp(addr, timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let s = connected.ok_or_else(|| {
            IpcError::storage(format!(
                "连接 AI Provider TCP 失败: {}",
                last_err.map(|e| e.to_string()).unwrap_or_default()
            ))
        })?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        s
    };

    if endpoint.is_tls {
        let connector = TlsConnector::new()
            .map_err(|e| IpcError::storage(format!("初始化 TLS 客户端失败: {e}")))?;
        let mut tls = connector
            .connect(&endpoint.host, tcp)
            .map_err(|e| IpcError::storage(format!("AI Provider TLS 握手失败: {e}")))?;
        tls.write_all(request_wire.as_bytes())
            .map_err(|e| IpcError::storage(format!("发送 AI Provider 请求失败: {e}")))?;
        tls.flush()
            .map_err(|e| IpcError::storage(format!("刷新 AI Provider 请求失败: {e}")))?;
        read_bounded_response(&mut tls)
    } else {
        let mut stream = tcp;
        stream
            .write_all(request_wire.as_bytes())
            .map_err(|e| IpcError::storage(format!("发送本地模型请求失败: {e}")))?;
        stream
            .flush()
            .map_err(|e| IpcError::storage(format!("刷新本地模型请求失败: {e}")))?;
        read_bounded_response(&mut stream)
    }
}

/// 在任意可读可写流上执行协议编解码（供本地 mock `TcpListener` 单测验证 3 协议零公网闭环）。
#[cfg(test)]
pub(crate) fn execute_protocol_over_plain_stream<S: Read + Write>(
    stream: &mut S,
    protocol: AiProviderProtocol,
    host: &str,
    port: u16,
    base_path: &str,
    model_id: &str,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
    api_key: Option<&str>,
) -> Result<(String, u64, u64, u64), IpcError> {
    let wire = build_protocol_http_request(
        protocol,
        host,
        port,
        base_path,
        model_id,
        system_prompt,
        user_prompt,
        max_tokens,
        api_key,
    )?;
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| IpcError::storage(format!("写入测试流失败: {e}")))?;
    stream
        .flush()
        .map_err(|e| IpcError::storage(format!("刷新测试流失败: {e}")))?;
    let raw = read_bounded_response(stream)?;
    parse_protocol_response(protocol, &raw)
}

fn utc_day_start_ms(now_ms: i64) -> i64 {
    if now_ms <= 0 {
        0
    } else {
        (now_ms / DAY_MS) * DAY_MS
    }
}

/// 检查每日 Token 预算护栏；超限则落库 `budget_exceeded` Trace 并拦截。
pub fn enforce_daily_token_budget(
    session: &VaultSession,
    provider: &AiProviderDto,
    now_ms: i64,
    session_id: Option<&str>,
) -> Result<u64, IpcError> {
    if provider.daily_token_limit == 0 {
        return Ok(0);
    }
    let used = repo_ai::sum_provider_tokens_since(
        &session.db,
        &provider.id,
        utc_day_start_ms(now_ms),
    )?;
    if used >= provider.daily_token_limit {
        let route_tier = if is_l1_loopback_provider(provider.protocol, &provider.base_url) {
            "L1_LOOPBACK"
        } else {
            "L2_BYOK"
        };
        let detail = format!(
            "每日 Token 软上限已触发: used={used} >= limit={}",
            provider.daily_token_limit
        );
        let _ = repo_ai::insert_ai_trace(
            &session.db,
            &NewAiTrace {
                session_id,
                provider_id: Some(&provider.id),
                protocol: provider.protocol.as_str(),
                model_id: &provider.model_id,
                route_tier,
                outcome: "budget_exceeded",
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                latency_ms: 0,
                cred_sha256_prefix: None,
                airlock_redacted_count: 0,
                detail: &detail,
                created_at: now_ms,
            },
        );
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: detail,
            detail: Some("AI_DAILY_TOKEN_LIMIT_EXCEEDED".to_string()),
        });
    }
    Ok(used)
}

/// 阶段 1 · 短持锁预备：执行全防窥拦截 -> Ollama 本地模型校验 -> 反 SSRF 校验 -> Token 预算检查 -> 凭据自引用解密 -> Airlock 双向占位脱敏 -> 协议报文构建并立即清零 API Key。
pub fn prepare_provider_invocation(
    session: &VaultSession,
    provider: &AiProviderDto,
    system_prompt: &str,
    raw_user_prompt: &str,
    session_id: Option<&str>,
    now_ms: i64,
) -> Result<PreparedAiInvocation, IpcError> {
    let route_tier = if is_l1_loopback_provider(provider.protocol, &provider.base_url) {
        "L1_LOOPBACK"
    } else {
        "L2_BYOK"
    };

    // 1. 全防窥态门禁（L2 强制阻断，L1 放行）
    if let Err(err) = assert_privacy_mask_allows_provider(provider.protocol, &provider.base_url) {
        let _ = repo_ai::insert_ai_trace(
            &session.db,
            &NewAiTrace {
                session_id,
                provider_id: Some(&provider.id),
                protocol: provider.protocol.as_str(),
                model_id: &provider.model_id,
                route_tier,
                outcome: "blocked",
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                latency_ms: 0,
                cred_sha256_prefix: None,
                airlock_redacted_count: 0,
                detail: "PRIVACY_MASK_BLOCKED",
                created_at: now_ms,
            },
        );
        return Err(err);
    }

    // 1.5 Ollama :cloud 远程路由硬拦截（零静默出境）
    if let Err(err) = assert_ollama_model_is_local(
        provider.protocol,
        &provider.model_id,
        provider.fast_model_id.as_deref(),
    ) {
        let _ = repo_ai::insert_ai_trace(
            &session.db,
            &NewAiTrace {
                session_id,
                provider_id: Some(&provider.id),
                protocol: provider.protocol.as_str(),
                model_id: &provider.model_id,
                route_tier,
                outcome: "blocked",
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                latency_ms: 0,
                cred_sha256_prefix: None,
                airlock_redacted_count: 0,
                detail: "OLLAMA_CLOUD_MODEL_BLOCKED",
                created_at: now_ms,
            },
        );
        return Err(err);
    }

    // 2. 端点与反 SSRF 校验
    let endpoint = parse_and_validate_endpoint(provider.protocol, &provider.base_url)?;

    // 3. 每日 Token 预算软上限校验
    enforce_daily_token_budget(session, provider, now_ms, session_id)?;

    // 4. 运行时凭据自引用解密（Zeroizing 内存态，组装报文后立刻清零）；
    //    若未绑定金库凭据且命中 Step-5，则只读回退环境变量 STEP_API_KEY。
    let (api_key_zeroizing, cred_fp) = {
        let (vault_key, vault_fp) =
            resolve_provider_credential(session, provider.credential_entity_id.as_deref())?;
        if vault_key.is_some() {
            (vault_key, vault_fp)
        } else if let Some((env_key, env_fp)) =
            resolve_step5_env_credential(&provider.model_id, &endpoint.host)
        {
            (Some(env_key), Some(env_fp))
        } else {
            (None, None)
        }
    };

    // 5. Airlock 双向占位脱敏（注入活跃邮件 OTP）
    let active_otps = airlock::collect_active_mail_otps(session, now_ms);
    let (sanitized_sys, sys_map) = airlock_session::tokenize_for_l2(system_prompt, &active_otps);
    let (sanitized_user, user_map) =
        airlock_session::tokenize_for_l2(raw_user_prompt, &active_otps);
    let airlock_redacted_count = (sys_map.len() + user_map.len()) as u32;

    // 6. 构造协议报文并立即 drop(api_key_zeroizing)
    let wire = build_protocol_http_request(
        provider.protocol,
        &endpoint.host,
        endpoint.port,
        &endpoint.base_path,
        &provider.model_id,
        &sanitized_sys,
        &sanitized_user,
        provider.max_tokens,
        api_key_zeroizing.as_ref().map(|z| z.as_str()),
    )?;
    drop(api_key_zeroizing);

    let timeout = Duration::from_millis(provider.timeout_ms.clamp(1_000, 120_000));
    Ok(PreparedAiInvocation {
        provider: provider.clone(),
        endpoint,
        route_tier,
        session_id: session_id.map(ToString::to_string),
        cred_sha256_prefix: cred_fp,
        airlock_redacted_count,
        sanitized_prompt: sanitized_user,
        timeout,
        wire,
    })
}

/// 连通性健康探针预备快捷入口。
pub fn prepare_provider_connection_test(
    session: &VaultSession,
    provider: &AiProviderDto,
    now_ms: i64,
) -> Result<PreparedAiInvocation, IpcError> {
    prepare_provider_invocation(
        session,
        provider,
        "You are a connectivity health probe. Reply with PONG.",
        "PING",
        None,
        now_ms,
    )
}

/// 阶段 2 · 无锁后台出网：消费 `PreparedAiInvocation`，发送请求后立刻 `drop(wire)` 零化内存，再解析协议响应。
pub fn execute_prepared_invocation(prepared: PreparedAiInvocation) -> ExecutedAiInvocation {
    let PreparedAiInvocation {
        provider,
        endpoint,
        route_tier,
        session_id,
        cred_sha256_prefix,
        airlock_redacted_count,
        sanitized_prompt,
        timeout,
        wire,
    } = prepared;

    let started = Instant::now();
    let raw_resp = send_ai_http_request(
        &endpoint,
        provider.proxy_mode,
        provider.proxy_url.as_deref(),
        timeout,
        &wire,
    );
    drop(wire);
    let latency_ms = started.elapsed().as_millis() as u64;
    let outcome = raw_resp.and_then(|bytes| parse_protocol_response(provider.protocol, &bytes));

    ExecutedAiInvocation {
        provider,
        route_tier,
        session_id,
        cred_sha256_prefix,
        airlock_redacted_count,
        sanitized_prompt,
        latency_ms,
        outcome,
    }
}

/// 阶段 3 · 重获短锁写 Trace 并组装响应。
pub fn finalize_ai_invocation(
    session: &VaultSession,
    executed: ExecutedAiInvocation,
    now_ms: i64,
) -> Result<AiChatResponse, IpcError> {
    let ExecutedAiInvocation {
        provider,
        route_tier,
        session_id,
        cred_sha256_prefix,
        airlock_redacted_count,
        sanitized_prompt,
        latency_ms,
        outcome,
    } = executed;

    match outcome {
        Ok((reply_text, prompt_tokens, completion_tokens, total_tokens)) => {
            let _ = repo_ai::insert_ai_trace(
                &session.db,
                &NewAiTrace {
                    session_id: session_id.as_deref(),
                    provider_id: Some(&provider.id),
                    protocol: provider.protocol.as_str(),
                    model_id: &provider.model_id,
                    route_tier,
                    outcome: "ok",
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    latency_ms,
                    cred_sha256_prefix: cred_sha256_prefix.as_deref(),
                    airlock_redacted_count,
                    detail: "AI 推理请求完成",
                    created_at: now_ms,
                },
            );
            Ok(AiChatResponse {
                text: reply_text,
                model_id: provider.model_id,
                prompt_tokens,
                completion_tokens,
                total_tokens,
                latency_ms,
                cred_sha256_prefix,
                airlock_redacted_count,
                route_tier: route_tier.to_string(),
                sanitized_prompt,
            })
        }
        Err(err) => {
            let _ = repo_ai::insert_ai_trace(
                &session.db,
                &NewAiTrace {
                    session_id: session_id.as_deref(),
                    provider_id: Some(&provider.id),
                    protocol: provider.protocol.as_str(),
                    model_id: &provider.model_id,
                    route_tier,
                    outcome: "error",
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    total_tokens: 0,
                    latency_ms,
                    cred_sha256_prefix: cred_sha256_prefix.as_deref(),
                    airlock_redacted_count,
                    detail: &err.message,
                    created_at: now_ms,
                },
            );
            Err(err)
        }
    }
}

/// 将单次推理结果映射为连通性探测响应（安全硬拦透传 `Err`，其余错误返回 `ok: false`）。
pub fn map_chat_result_to_test_response(
    provider: &AiProviderDto,
    resp: Result<AiChatResponse, IpcError>,
) -> Result<TestAiProviderResponse, IpcError> {
    match resp {
        Ok(chat) => Ok(TestAiProviderResponse {
            provider_id: provider.id.clone(),
            protocol: provider.protocol,
            model_id: chat.model_id,
            ok: true,
            latency_ms: chat.latency_ms,
            total_tokens: chat.total_tokens,
            cred_sha256_prefix: chat.cred_sha256_prefix,
            detail: format!("连接成功（{}ms）", chat.latency_ms),
        }),
        Err(err) => {
            if err.detail.as_deref() == Some("PRIVACY_MASK_BLOCKED")
                || err.detail.as_deref() == Some("AI_DAILY_TOKEN_LIMIT_EXCEEDED")
                || err.detail.as_deref() == Some("OLLAMA_CLOUD_MODEL_BLOCKED")
            {
                return Err(err);
            }
            Ok(TestAiProviderResponse {
                provider_id: provider.id.clone(),
                protocol: provider.protocol,
                model_id: provider.model_id.clone(),
                ok: false,
                latency_ms: 0,
                total_tokens: 0,
                cred_sha256_prefix: None,
                detail: err.message,
            })
        }
    }
}

/// 统一调用入口：执行全防窥拦截 -> 反 SSRF 校验 -> Token 预算检查 -> 凭据自引用解密 -> Airlock 双向占位脱敏 -> 协议发包 -> Trace 落库。
pub fn invoke_provider_for_session(
    session: &VaultSession,
    provider: &AiProviderDto,
    system_prompt: &str,
    raw_user_prompt: &str,
    session_id: Option<&str>,
    now_ms: i64,
) -> Result<AiChatResponse, IpcError> {
    let prepared = prepare_provider_invocation(
        session,
        provider,
        system_prompt,
        raw_user_prompt,
        session_id,
        now_ms,
    )?;
    let executed = execute_prepared_invocation(prepared);
    finalize_ai_invocation(session, executed, now_ms)
}

/// 测试单个已配置 Provider 的连通性并记录 Trace。
pub fn test_provider_connection(
    session: &VaultSession,
    provider: &AiProviderDto,
    now_ms: i64,
) -> Result<TestAiProviderResponse, IpcError> {
    let resp = invoke_provider_for_session(
        session,
        provider,
        "You are a connectivity health probe. Reply with PONG.",
        "PING",
        None,
        now_ms,
    );
    map_chat_result_to_test_response(provider, resp)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod r4_14_cloud_guard_tests {
    use super::*;

    #[test]
    fn ollama_native_config_and_request_block_cloud_models() {
        for bad in ["qwen3:32b-cloud", "llama3:cloud", "deepseek-r1:cloud"] {
            let err = validate_provider_config(
                AiProviderProtocol::OllamaNative,
                "http://127.0.0.1:11434",
                bad,
                None,
            )
            .expect_err("cloud model must be blocked");
            assert_eq!(err.code, IpcErrorCode::ValidationFailed);
            assert_eq!(err.detail.as_deref(), Some("OLLAMA_CLOUD_MODEL_BLOCKED"));

            let req_err = build_protocol_http_request(
                AiProviderProtocol::OllamaNative,
                "127.0.0.1",
                11434,
                "",
                bad,
                "sys",
                "hi",
                64,
                None,
            )
            .expect_err("request builder must block cloud model");
            assert_eq!(req_err.detail.as_deref(), Some("OLLAMA_CLOUD_MODEL_BLOCKED"));
        }

        let fast_err = validate_provider_config(
            AiProviderProtocol::OllamaNative,
            "http://127.0.0.1:11434",
            "gemma4:27b-q4_k_m",
            Some("llama3:cloud"),
        )
        .expect_err("cloud fast_model_id must be blocked");
        assert_eq!(fast_err.detail.as_deref(), Some("OLLAMA_CLOUD_MODEL_BLOCKED"));

        for ok_model in ["gemma4:27b-q4_k_m", "qwen3.5:9b"] {
            assert!(validate_provider_config(
                AiProviderProtocol::OllamaNative,
                "http://127.0.0.1:11434",
                ok_model,
                None,
            )
            .is_ok());
        }

        assert!(assert_ollama_model_is_local(
            AiProviderProtocol::OpenaiCompat,
            "custom-cloud",
            None,
        )
        .is_ok());
    }

    #[test]
    fn step5_openai_compat_request_sets_low_reasoning_effort_and_budget() {
        assert!(is_step5_model("step-5"));
        assert!(is_step5_model("step/step-5"));
        assert!(is_step5_model("STEP-5"));
        assert!(!is_step5_model("gpt-4o-mini"));

        let wire = build_protocol_http_request(
            AiProviderProtocol::OpenaiCompat,
            "api.stepfun.ai",
            443,
            "/v1",
            "step-5",
            "You are a vault risk analyst.",
            "weak=2 reused=3 totp_missing=4",
            256,
            Some("test-placeholder-token"),
        )
        .expect("build step-5 request");

        let wire_str = wire.as_str();
        assert!(wire_str.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
        assert!(wire_str.contains("Authorization: Bearer test-placeholder-token\r\n"));
        let (_, json_body) = wire_str.split_once("\r\n\r\n").expect("http body");
        let parsed: serde_json::Value = serde_json::from_str(json_body).expect("valid json body");
        assert_eq!(parsed["model"], "step-5");
        assert_eq!(parsed["max_tokens"], 256);
        assert_eq!(parsed["reasoning_effort"], "low");
        assert_eq!(parsed["stream"], false);
    }

    #[test]
    #[ignore = "live Step-5 risk-analysis smoke test; requires STEP_API_KEY env var"]
    fn live_step5_risk_analysis_smoke() {
        let base_url = std::env::var("STEP_BASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://api.stepfun.ai/v1".to_string());
        let model_id = std::env::var("STEP_MODEL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "step-5".to_string());
        assert!(
            std::env::var("STEP_API_KEY")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false),
            "STEP_API_KEY must be set to run live_step5_risk_analysis_smoke"
        );

        let endpoint = parse_and_validate_endpoint(AiProviderProtocol::OpenaiCompat, &base_url)
            .expect("validate step-5 https endpoint");
        let (api_key, cred_fp) = resolve_step5_env_credential(&model_id, &endpoint.host)
            .expect("resolve STEP_API_KEY from env");

        // Airlock 脱敏验证：即使输入含疑似密料也先经 L2 气闸剥离，且只发脱敏聚合风险摘要
        let raw_summary = "Vault risk summary (sanitized): weak_passwords=2, reused_passwords=3, expiring_30d=1, totp_missing=4, nhi_scope_drifted=1, sample_leak=sk-proj-99887766554433221100";
        let (sanitized_user, redaction_map) = airlock_session::tokenize_for_l2::<&str>(raw_summary, &[]);
        assert!(
            !sanitized_user.contains("sk-proj-99887766554433221100"),
            "airlock must redact secret before outbound Step-5 call"
        );
        let redacted_count = redaction_map.len();

        let sys_prompt = "You are Anchor Vault's offline-first security advisor. Reply in concise Chinese with 3 numbered action items (<= 100 chars total). Never ask for raw secrets.";
        let wire = build_protocol_http_request(
            AiProviderProtocol::OpenaiCompat,
            &endpoint.host,
            endpoint.port,
            &endpoint.base_path,
            &model_id,
            sys_prompt,
            &sanitized_user,
            256,
            Some(api_key.as_str()),
        )
        .expect("build live Step-5 wire");
        drop(api_key);

        let proxy_url = std::env::var("STEP_PROXY_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let proxy_mode = if proxy_url.is_some() {
            AiProxyMode::HttpConnect
        } else {
            AiProxyMode::Direct
        };

        let start = std::time::Instant::now();
        let raw_resp = send_ai_http_request(
            &endpoint,
            proxy_mode,
            proxy_url.as_deref(),
            Duration::from_secs(45),
            &wire,
        )
        .expect("Step-5 HTTPS call failed");
        let latency_ms = start.elapsed().as_millis() as u64;
        let (content, prompt_tok, completion_tok, total_tok) =
            parse_protocol_response(AiProviderProtocol::OpenaiCompat, &raw_resp)
                .expect("parse Step-5 response");
        assert!(!content.trim().is_empty(), "Step-5 returned empty content");

        println!("STEP5_LIVE_OK=true");
        println!("STEP5_MODEL={model_id}");
        println!("STEP5_CRED_FP={cred_fp}");
        println!("STEP5_AIRLOCK_REDACTED={redacted_count}");
        println!("STEP5_LATENCY_MS={latency_ms}");
        println!("STEP5_TOKENS=prompt:{prompt_tok},completion:{completion_tok},total:{total_tok}");
        println!("STEP5_CONTENT_BEGIN");
        println!("{content}");
        println!("STEP5_CONTENT_END");
    }
}
