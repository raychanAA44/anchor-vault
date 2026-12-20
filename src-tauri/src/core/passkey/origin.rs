//! Passkey 原点锁（ADV-13）：严格校验 Top-Level Origin 与 WebAuthn RP ID 安全边界。
//!
//! 规则：
//! * 仅允许 `https://`（显式环回 `http://localhost[:port]`）；
//! * 拒绝 IP 字面量、用户信息注入（`https://good@evil.com`）、路径/查询/片段、通配符；
//! * 拒绝公共后缀作为 `rp_id`（`com`、`co.uk`、`github.io` 等）；
//! * origin host 必须等于 `rp_id` 或为其合法子域（`ends_with(".{rp_id}")`），
//!   阻断前缀欺骗（`evil-github.com` 冒充 `github.com`）与后缀扩展欺骗。

use std::net::Ipv4Addr;

/// 常见公共后缀（单标签 TLD 统一在 `validate_rp_id` 中拒绝，此处补充多标签公共后缀）。
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
    "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "com.ar", "org.ar", "gob.ar", "edu.ar",
    "github.io", "gitlab.io", "githubusercontent.com", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "herokuapp.com", "appspot.com", "web.app",
    "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
    "blogspot.com", "wordpress.com", "tumblr.com", "neocities.org", "surge.sh",
    "fly.dev", "onrender.com", "railway.app", "glitch.me", "repl.co",
];

/// 单标签公共后缀/顶级域（`validate_rp_id` 已拒绝任何单标签非 localhost，保留显式清单便于审计）。
const SINGLE_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "com", "org", "net", "gov", "edu", "mil", "int", "app", "dev", "io", "co", "uk", "de",
    "fr", "jp", "cn", "ru", "br", "in", "au", "ca", "us", "ch", "nl", "se", "no", "it", "es",
    "pl", "xyz", "top", "site", "online", "info", "biz", "me", "tv", "cc", "ai", "cloud",
    "tech", "store", "shop", "blog", "page", "site", "website", "space", "pro", "name",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub normalized: String,
}

fn is_public_suffix(candidate: &str) -> bool {
    if SINGLE_LABEL_PUBLIC_SUFFIXES.contains(&candidate) {
        return true;
    }
    MULTI_LABEL_PUBLIC_SUFFIXES.contains(&candidate)
}

fn is_ip_literal(host: &str) -> bool {
    if host.starts_with('[') || host.ends_with(']') || host.contains(':') {
        return true;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    // 任何纯数字/点组合（如 `127.0.0.1`、`999.1.1.1` 这类近似 IP 字面量）一律拒绝。
    !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn validate_dns_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("host 为空或超长".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("host 含非法点号".to_string());
    }
    if host.contains('*') || host.contains('_') || host.contains('@') {
        return Err("host 含禁用字符".to_string());
    }
    if is_ip_literal(host) {
        return Err("拒绝 IP 字面量".to_string());
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("host 标签长度非法".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("host 标签不得以连字符开头或结尾".to_string());
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err("host 含非法字符".to_string());
        }
    }
    Ok(())
}

/// 校验并归一化 WebAuthn RP ID（小写）。拒绝公共后缀、IP 字面量、通配符与非法标签。
pub fn validate_rp_id(rp_id: &str) -> Result<String, String> {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err("rp_id 为空或超长".to_string());
    }
    if rp_id.trim() != rp_id {
        return Err("rp_id 不得含首尾空白".to_string());
    }
    if rp_id.contains('*') || rp_id.contains('/') || rp_id.contains('@') || rp_id.contains(':') {
        return Err("rp_id 含禁用字符".to_string());
    }
    let normalized = rp_id.to_ascii_lowercase();
    validate_dns_host(&normalized)?;
    if normalized == "localhost" {
        return Ok(normalized);
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
        return Err("rp_id 不得为单标签公共后缀/顶级域".to_string());
    }
    if is_public_suffix(&normalized) {
        return Err("rp_id 不得为公共后缀".to_string());
    }
    // 若末两段构成多标签公共后缀，则 rp_id 必须在公共后缀前还有可注册标签（如 user.github.io）。
    if labels.len() == 2 && is_public_suffix(&normalized) {
        return Err("rp_id 不得为多标签公共后缀".to_string());
    }
    if normalized.split('.').any(|l| l.is_empty()) {
        return Err("rp_id 标签为空".to_string());
    }
    Ok(normalized)
}

/// 解析并校验 Origin。仅接受无用户信息、无路径、无查询/片段的 Top-Level Origin。
pub fn validate_origin(origin: &str) -> Result<ParsedOrigin, String> {
    if origin.is_empty() || origin.len() > 2048 {
        return Err("origin 为空或超长".to_string());
    }
    if origin.trim() != origin {
        return Err("origin 不得含首尾空白".to_string());
    }
    let (scheme_raw, rest) = origin
        .split_once("://")
        .ok_or_else(|| "origin 缺少 scheme://".to_string())?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err("origin 仅允许 https（或显式环回 http://localhost）".to_string());
    }
    if rest.is_empty() {
        return Err("origin 缺少 host".to_string());
    }
    if rest.contains(['@', '?', '#', '/', '\\', '%']) {
        return Err("origin 不得包含用户信息、路径、查询或片段".to_string());
    }
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("origin 含空白或控制字符".to_string());
    }
    if rest.starts_with('[') || rest.contains('[') || rest.contains(']') {
        return Err("拒绝 IPv6 字面量".to_string());
    }
    let (host_raw, port) = match rest.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return Err("origin 端口非法".to_string());
            }
            let parsed: u32 = p.parse().map_err(|_| "origin 端口非法".to_string())?;
            if parsed == 0 || parsed > 65535 {
                return Err("origin 端口越界".to_string());
            }
            (h, Some(parsed as u16))
        }
        None => (rest, None),
    };
    // 二次拒绝任何冒号（IPv6 / 畸形多端口）。
    if host_raw.contains(':') {
        return Err("origin host 含非法冒号".to_string());
    }
    let host = host_raw.to_ascii_lowercase();
    validate_dns_host(&host)?;
    if scheme == "http" && host != "localhost" {
        return Err("非环回 origin 必须使用 https".to_string());
    }
    let mut normalized = format!("{scheme}://{host}");
    if let Some(p) = port {
        normalized.push_str(&format!(":{p}"));
    }
    Ok(ParsedOrigin {
        scheme,
        host,
        port,
        normalized,
    })
}

/// 严格校验 `origin` 与 `rp_id` 的归属关系，返回归一化 origin 与 rp_id。
pub fn validate_origin_for_rp_id(origin: &str, rp_id: &str) -> Result<(String, String), String> {
    let rp = validate_rp_id(rp_id)?;
    let parsed = validate_origin(origin)?;
    let host_matches = if rp == "localhost" {
        parsed.host == "localhost"
    } else {
        parsed.host == rp || parsed.host.ends_with(&format!(".{rp}"))
    };
    if !host_matches {
        return Err("origin host 与 rp_id 不匹配（跨站/前缀欺骗）".to_string());
    }
    // 环回 http 仅允许 localhost 自身；`https://foo.localhost` 不作为合法 RP 归属。
    if parsed.scheme == "http" && rp != "localhost" {
        return Err("环回 http 仅允许 rp_id=localhost".to_string());
    }
    Ok((parsed.normalized, rp))
}

