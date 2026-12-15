//! Wave R4-9 · 域锁定 HTTP 凭据注入代理（`exec.http`）。
//!
//! 安全钢线：
//! 1. 全模块唯一出网口 `connect_domain_locked_tcp`，严格挂牌单点白名单 `exec_http_domain_locked_proxy`；
//! 2. 复用 `crate::core::net_probe::validate_public_https_url` 反 SSRF（仅允许公网 HTTPS，拦截私网/回环/元数据 IP）；
//! 3. 强校验请求 URL host 精确匹配目标凭据实体已绑定的 domain/url 白名单；
//! 4. 严禁 3xx 跳转（遇 300..=399 直接拒绝 `MCP_HTTP_REDIRECT_FORBIDDEN`）；
//! 5. 响应体硬上限 256 KiB，经 4 编码反回显清洗（原文 / Base64 / URL / Hex）+ Airlock 脱敏后返回；
//! 6. 审计仅记录 12 位 `cred_sha256` 前缀与目标域名，绝不落明文。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use native_tls::TlsConnector;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::entities::SecretKind;
use crate::core::mcp_server::{
    av_pointer_field_to_secret_kind, blind_exec, compute_credential_sha256_12, parse_av_pointer,
    McpHostManager,
};
use crate::core::net_probe;
use crate::ipc::{IpcError, IpcErrorCode};
use crate::local_engine::airlock;

/// 解析 `exec.http` 凭据目标：优先支持 `credential_ref: "av://entity/<id>/<field>"`（兼容 `av://<id>/<field>`），
/// 未传 `credential_ref` 时 100% 向后兼容既有 `entity_id` + `secret_kind`。
pub fn resolve_http_credential_target(
    credential_ref: Option<&str>,
    entity_id: Option<&str>,
    fallback_kind: SecretKind,
) -> Result<(String, String, SecretKind), IpcError> {
    if let Some(raw_ref) = credential_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let ptr = parse_av_pointer(raw_ref).map_err(IpcError::invalid_argument)?;
        let kind = av_pointer_field_to_secret_kind(&ptr.field)?;
        blind_exec::validate_blind_secret_kind(&kind)?;
        return Ok((ptr.entity_id, ptr.field, kind));
    }
    let eid = entity_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IpcError::invalid_argument("缺少 entity_id 或 credential_ref"))?;
    blind_exec::validate_blind_secret_kind(&fallback_kind)?;
    let field = match fallback_kind {
        SecretKind::ApiKey => "api_key",
        SecretKind::Password => "password",
        SecretKind::OauthToken => "oauth_token",
        _ => "secret",
    };
    Ok((eid.to_string(), field.to_string(), fallback_kind))
}

pub const MAX_HTTP_PROXY_BODY_BYTES: usize = 256 * 1024;
const HTTP_PROXY_TIMEOUT_SECS: u64 = 15;
const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

/// 从实体属性中提取已绑定的域名白名单（小写去重）。
pub fn extract_entity_allowed_domains(attributes: &Value) -> Vec<String> {
    let mut domains = Vec::new();
    collect_domains_from_value(attributes, &mut domains);
    domains.sort();
    domains.dedup();
    domains
}

fn collect_domains_from_value(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "domain"
                        | "domains"
                        | "allowed_domains"
                        | "host"
                        | "hostname"
                        | "url"
                        | "login_url"
                        | "base_url"
                        | "endpoint_url"
                        | "api_url"
                        | "website"
                ) {
                    extract_host_strings(v, out);
                } else if v.is_object() || v.is_array() {
                    collect_domains_from_value(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_domains_from_value(item, out);
            }
        }
        _ => {}
    }
}

fn extract_host_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(raw) => {
            if let Some(host) = normalize_host_from_url_or_domain(raw) {
                out.push(host);
            }
        }
        Value::Array(items) => {
            for item in items {
                extract_host_strings(item, out);
            }
        }
        _ => {}
    }
}

pub fn normalize_host_from_url_or_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_only.is_empty() || host_only.contains(char::is_whitespace) {
        return None;
    }
    Some(host_only)
}

/// 强校验目标请求 host 精��匹配实体绑定白名单（禁止空表、禁止跨站）。
pub fn assert_host_matches_whitelist(
    target_host: &str,
    allowed_domains: &[String],
) -> Result<(), IpcError> {
    let normalized = target_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if allowed_domains.is_empty() {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "目标凭据实体未绑定任何域名/URL 白名单，禁止通过 exec.http 注入".to_string(),
            detail: Some("MCP_HTTP_DOMAIN_NOT_ALLOWED".to_string()),
        });
    }
    if !allowed_domains.iter().any(|d| d == &normalized) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!(
                "目标域名 {normalized} 不在凭据实体绑定白名单内（允许: {}）",
                allowed_domains.join(", ")
            ),
            detail: Some("MCP_HTTP_DOMAIN_NOT_ALLOWED".to_string()),
        });
    }
    Ok(())
}

fn validate_header_name(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::validation_failed(
            "header_name 仅允许 ASCII 字母、数字、'-' 与 '_'",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_method(raw: &str) -> Result<String, IpcError> {
    let upper = raw.trim().to_ascii_uppercase();
    if !ALLOWED_HTTP_METHODS.iter().any(|m| *m == upper) {
        return Err(IpcError::validation_failed(format!(
            "不支持的 HTTP 方法: {raw}"
        )));
    }
    Ok(upper)
}

fn connect_domain_locked_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, IpcError> {
    // # ALLOW_V4_NET: exec_http_domain_locked_proxy
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| IpcError::storage(format!("exec.http TCP 连接失败: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

fn build_http_request_wire(
    method: &str,
    host: &str,
    port: u16,
    path_and_query: &str,
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
) -> Zeroizing<String> {
    let host_hdr = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let clean_prefix = header_prefix.replace(['\r', '\n'], "");
    let payload = body.unwrap_or("");
    let content_headers = if !payload.is_empty() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
    } else {
        String::new()
    };
    Zeroizing::new(format!(
        "{method} {path_and_query} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: AnchorVault-McpHttpProxy/1.0\r\n\
         Accept: application/json, text/plain;q=0.9, */*;q=0.5\r\n\
         {header_name}: {clean_prefix}{}\r\n\
         {content_headers}\
         Connection: close\r\n\r\n\
         {payload}",
        secret.as_str()
    ))
}

/// 解析 HTTP 响应、拦截 3xx 跳转、限制 256 KiB 并执行 4 编码反回显清洗。
pub(crate) fn read_and_scrub_http_response<R: Read>(
    mut reader: R,
    secret: &Zeroizing<String>,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<(u16, String, u32, bool), IpcError> {
    let max_wire = MAX_HTTP_PROXY_BODY_BYTES + 16 * 1024;
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_wire.saturating_sub(raw.len());
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                let take = n.min(remaining);
                raw.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                break;
            }
            Err(e) => return Err(IpcError::storage(format!("读取 exec.http 响应失败: {e}"))),
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IpcError::storage("exec.http 响应缺少 HTTP 头部边界"))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| IpcError::storage("exec.http 响应头非 UTF-8"))?;
    let status_line = header_text.lines().next().unwrap_or_default();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // 严禁跟随 3xx 跳转，防止通过重定向将凭据带往第三方域。
    if (300..=399).contains(&status_code) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!("exec.http 拒绝 3xx 重定向响应 (HTTP {status_code})"),
            detail: Some("MCP_HTTP_REDIRECT_FORBIDDEN".to_string()),
        });
    }

    let body_slice = &raw[header_end + 4..];
    let capped_len = body_slice.len().min(MAX_HTTP_PROXY_BODY_BYTES);
    if body_slice.len() > MAX_HTTP_PROXY_BODY_BYTES {
        truncated = true;
    }
    let body_text = String::from_utf8_lossy(&body_slice[..capped_len]).to_string();

    let secrets = [secret.as_str()];
    let (four_enc_clean, enc_redacted) =
        blind_exec::scrub_secret_four_encodings(&body_text, &secrets);
    let air = airlock::sanitize_outbound(&four_enc_clean, active_mail_otps, &secrets);
    let total_redacted = enc_redacted.saturating_add(air.redacted_count);

    Ok((status_code, air.sanitized_text, total_redacted, truncated))
}

/// 执行域锁定 HTTPS 凭据注入代理请求（全流程零明文泄露）。
pub fn execute_domain_locked_http(
    method: &str,
    url: &str,
    allowed_domains: &[String],
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let clean_method = validate_method(method)?;
    let clean_header = validate_header_name(header_name)?;
    let target = net_probe::validate_public_https_url(url)?;
    assert_host_matches_whitelist(&target.host, allowed_domains)?;

    let wire = build_http_request_wire(
        &clean_method,
        &target.host,
        target.port,
        &target.path_and_query,
        &clean_header,
        header_prefix,
        secret,
        body,
    );

    let started = Instant::now();
    let timeout = Duration::from_secs(HTTP_PROXY_TIMEOUT_SECS);
    let addrs = net_probe::resolve_public_socket_addrs(&target)?;
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| IpcError::storage("未解析到有效公网目标地址"))?;
    let tcp = connect_domain_locked_tcp(addr, timeout)?;
    let connector = TlsConnector::new()
        .map_err(|e| IpcError::storage(format!("初始化 exec.http TLS 失败: {e}")))?;
    let mut tls = connector
        .connect(&target.host, tcp)
        .map_err(|e| IpcError::storage(format!("exec.http TLS 握手失败: {e}")))?;

    tls.write_all(wire.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|e| IpcError::storage(format!("发送 exec.http 请求失败: {e}")))?;
    drop(wire);

    let (status_code, clean_body, redacted_count, truncated) =
        read_and_scrub_http_response(&mut tls, secret, active_mail_otps)?;
    let latency_ms = started.elapsed().as_millis() as u64;

    Ok(json!({
        "status_code": status_code,
        "target_host": target.host,
        "latency_ms": latency_ms,
        "redacted_count": redacted_count,
        "truncated": truncated,
        "body": clean_body,
    }))
}

/// Wave R4-15 · 支持 `av://` 指针解析与 `CredRotationTracker` 热轮换审计的 `exec.http` 包装入口，
/// 响应附带非敏感 `credential_rotated: bool` 与 `cred_sha256_prefix`。
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn execute_domain_locked_http_with_rotation(
    manager: &McpHostManager,
    client_id: &str,
    now_ms: i64,
    credential_ref: Option<&str>,
    entity_id: Option<&str>,
    fallback_kind: SecretKind,
    method: &str,
    url: &str,
    allowed_domains: &[String],
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let (resolved_eid, resolved_field, _) =
        resolve_http_credential_target(credential_ref, entity_id, fallback_kind)?;
    let cred_fp = compute_credential_sha256_12(secret.as_str());
    let rotation = manager.observe_credential_injection(
        now_ms,
        client_id,
        &resolved_eid,
        &resolved_field,
        &cred_fp,
    );
    let mut resp = execute_domain_locked_http(
        method,
        url,
        allowed_domains,
        header_name,
        header_prefix,
        secret,
        body,
        active_mail_otps,
    )?;
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("credential_rotated".to_string(), json!(rotation.rotated));
        obj.insert("cred_sha256_prefix".to_string(), json!(cred_fp));
    }
    Ok(resp)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_http_over_plain_stream_with_rotation(
    manager: &McpHostManager,
    client_id: &str,
    now_ms: i64,
    credential_ref: Option<&str>,
    entity_id: Option<&str>,
    fallback_kind: SecretKind,
    stream: TcpStream,
    method: &str,
    host: &str,
    path_and_query: &str,
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let (resolved_eid, resolved_field, _) =
        resolve_http_credential_target(credential_ref, entity_id, fallback_kind)?;
    let cred_fp = compute_credential_sha256_12(secret.as_str());
    let rotation = manager.observe_credential_injection(
        now_ms,
        client_id,
        &resolved_eid,
        &resolved_field,
        &cred_fp,
    );
    let mut resp = execute_http_over_plain_stream(
        stream,
        method,
        host,
        path_and_query,
        header_name,
        header_prefix,
        secret,
        body,
        active_mail_otps,
    )?;
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("credential_rotated".to_string(), json!(rotation.rotated));
        obj.insert("cred_sha256_prefix".to_string(), json!(cred_fp));
    }
    Ok(resp)
}

#[cfg(test)]
pub(crate) fn execute_http_over_plain_stream(
    mut stream: TcpStream,
    method: &str,
    host: &str,
    path_and_query: &str,
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let clean_method = validate_method(method)?;
    let clean_header = validate_header_name(header_name)?;
    let wire = build_http_request_wire(
        &clean_method,
        host,
        443,
        path_and_query,
        &clean_header,
        header_prefix,
        secret,
        body,
    );
    stream
        .write_all(wire.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| IpcError::storage(format!("mock write 失败: {e}")))?;
    drop(wire);
    let (status_code, clean_body, redacted_count, truncated) =
        read_and_scrub_http_response(&mut stream, secret, active_mail_otps)?;
    Ok(json!({
        "status_code": status_code,
        "target_host": host,
        "redacted_count": redacted_count,
        "truncated": truncated,
        "body": clean_body,
    }))
}
