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
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use native_tls::TlsConnector;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
pub const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
pub const DEFAULT_HTTP_READONLY_METHODS: &[&str] = &["GET", "HEAD"];
const WRITE_HTTP_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// 双轴正交审批的「轴 2 · 审批档位」：与能力边界（方法/路径/域名）彻底解耦。
/// * `Standing` ↔ DB `auto_readonly`：仅限 L0 唯读查询 / 只读 http_acl，免弹窗但 100% 写审计链；
/// * `Session` ↔ DB `session`：有界会话租约（15m/1h），绑定 `(client, host, method, path_prefix)` 或规范化 `argv` SHA-256；
/// * `Each`（默认）↔ DB `each`：每次请求显式人工审批；
/// 任何写/执行/代登/支付试图降级为 `Standing` 一律 `validation_failed (STANDING_FORBIDDEN_FOR_MUTATION)`。
pub const STANDING_FORBIDDEN_FOR_MUTATION: &str = "STANDING_FORBIDDEN_FOR_MUTATION";
pub const EACH_APPROVAL_REQUIRED: &str = "EACH_APPROVAL_REQUIRED";
pub const SESSION_APPROVAL_REQUIRED: &str = "SESSION_APPROVAL_REQUIRED";
pub const SESSION_LEASE_SCOPE_EXEC_CLI: &str = "exec.cli";
pub const SESSION_LEASE_SCOPE_EXEC_HTTP: &str = "exec.http";
pub const SESSION_LEASE_SCOPE_INJECT_ENV: &str = "coding_shield.inject_env";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalTier {
    Standing,
    Session,
    #[default]
    Each,
}

/// 持久化/策略层兼容枚举（DB 枚举名与既有集成测试契约保持不变）：
/// * `ReadOnlyAuto` ↔ `ApprovalTier::Standing`（DB `auto_readonly`）
/// * `EachWrite` ↔ `ApprovalTier::Each`（DB `each`）
/// * `EachAll` ↔ `ApprovalTier::Session`（DB `session`；语义已从「每次显式」校准为「有界会话租约」）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HttpApprovalMode {
    #[serde(alias = "standing", alias = "read_only", alias = "readonly", alias = "readonly_auto", alias = "auto")]
    ReadOnlyAuto,
    #[default]
    #[serde(alias = "each", alias = "per_write", alias = "every_write")]
    EachWrite,
    #[serde(alias = "session", alias = "each_all", alias = "all", alias = "each_request", alias = "every_request")]
    EachAll,
}

impl HttpApprovalMode {
    pub fn parse(raw: &str) -> Option<Self> {
        ApprovalTier::parse(raw).map(Self::from_approval_tier)
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyAuto => "auto_readonly",
            Self::EachWrite => "each",
            Self::EachAll => "session",
        }
    }

    /// Schema v12 `http_acl_rules.approval_mode` 严格映射（DB CHECK: `each | session | auto_readonly`）：
    /// * `each` ↔ `EachWrite`（`ApprovalTier::Each`：写方法每次显式审批）
    /// * `session` ↔ `EachAll`（`ApprovalTier::Session`：有界会话租约绑定指纹）
    /// * `auto_readonly` ↔ `ReadOnlyAuto`（`ApprovalTier::Standing`：仅 L0 唯读，禁写方法）
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "each" => Some(Self::EachWrite),
            "session" => Some(Self::EachAll),
            "auto_readonly" | "standing" => Some(Self::ReadOnlyAuto),
            _ => None,
        }
    }

    /// 读取侧 Fail-Closed 回退：未知 DB 枚举一律退回 `EachWrite`（`ApprovalTier::Each`）。
    pub fn from_db_str_or_each(raw: &str) -> Self {
        Self::from_db_str(raw).unwrap_or(Self::EachWrite)
    }

    /// 反向持久化映射：写入 `http_acl_rules.approval_mode` 的唯一合法 DB 枚举值。
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::ReadOnlyAuto => "auto_readonly",
            Self::EachWrite => "each",
            Self::EachAll => "session",
        }
    }

    /// 正交审批档位投影（WO-P0-03 校准核心：`session` 不再误映射为「每次显式」而是 `Session` 租约档）。
    pub fn approval_tier(self) -> ApprovalTier {
        match self {
            Self::ReadOnlyAuto => ApprovalTier::Standing,
            Self::EachWrite => ApprovalTier::Each,
            Self::EachAll => ApprovalTier::Session,
        }
    }

    pub fn from_approval_tier(tier: ApprovalTier) -> Self {
        match tier {
            ApprovalTier::Standing => Self::ReadOnlyAuto,
            ApprovalTier::Session => Self::EachAll,
            ApprovalTier::Each => Self::EachWrite,
        }
    }
}

impl ApprovalTier {
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "standing" | "auto_readonly" | "read_only_auto" | "readonly_auto"
            | "read_only" | "readonly" | "auto" => Some(Self::Standing),
            "session" | "session_lease" | "lease" => Some(Self::Session),
            "each" | "each_write" | "eachwrite" | "each_all" | "each_request"
            | "per_write" | "every_write" | "every_request" | "all" => Some(Self::Each),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standing => "standing",
            Self::Session => "session",
            Self::Each => "each",
        }
    }

    /// Schema v12 `http_acl_rules.approval_mode` 严格双向映射（DB CHECK: `each | session | auto_readonly`）：
    /// * `auto_readonly` ↔ `Standing`（仅 L0 唯读，写方法配置一律 `STANDING_FORBIDDEN_FOR_MUTATION`）
    /// * `session` ↔ `Session`（有界会话租约，绑定规范化请求指纹 SHA-256）
    /// * `each` ↔ `Each`（默认：写方法每次显式审批）
    /// 非法字符串返回 `None`，写入侧拒绝、读取侧回退 `Each`。
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "each" => Some(Self::Each),
            "session" => Some(Self::Session),
            "auto_readonly" | "standing" => Some(Self::Standing),
            _ => None,
        }
    }

    /// 读取侧 Fail-Closed 回退：未知 DB 枚举一律退回 `Each`（默认更安全，绝不退为只读自动放行）。
    pub fn from_db_str_or_each(raw: &str) -> Self {
        Self::from_db_str(raw).unwrap_or(Self::Each)
    }

    /// 反向持久化映射：写入 `http_acl_rules.approval_mode` 的唯一合法 DB 枚举值。
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Standing => "auto_readonly",
            Self::Session => "session",
            Self::Each => "each",
        }
    }

    /// 变更类请求试图置为 `Standing` 的统一 Fail-Closed 错误（ValidationFailed + 精确子码）。
    pub fn standing_forbidden_error(scope: &str) -> IpcError {
        IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!(
                "{scope} 属于写/执行/代登/支付变更面，严禁降级为 standing（auto_readonly）档位"
            ),
            detail: Some(STANDING_FORBIDDEN_FOR_MUTATION.to_string()),
        }
    }
}

/// 仅 L0 唯读查询与无状态探活工具允许 `Standing` 免弹；`exec.http` 仅当方法为 GET/HEAD 且策略无写方法时允许。
pub fn tool_allows_standing(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "vault.list_entities_summary"
            | "vault.get_entity_metadata"
            | "vault.check_risk_propagation"
            | "vault.query"
            | "vault.compile"
            | "vault.scan"
            | "vault.probe"
            | "policy.query"
            | "control.provider"
            | "control.capabilities"
            | "exec.http"
    )
}

/// 永久锁死于 `Each` 档位的写提案 / 代登 / 支付工具（`Session` 也禁止降级）。
pub fn tool_requires_each_tier(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "vault.stage" | "vault.browser_autofill" | "payment.spend_request"
    )
}

/// 校验某工具请求所宣称的审批档位；`args` 用于 `exec.http` 方法级只读判定。
pub fn assert_tool_approval_tier(
    tool_name: &str,
    tier: ApprovalTier,
    args: &Value,
) -> Result<(), IpcError> {
    if tier == ApprovalTier::Session && tool_requires_each_tier(tool_name) {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!("{tool_name} 永久锁死 each 档位，禁止降级为 session"),
            detail: Some(EACH_APPROVAL_REQUIRED.to_string()),
        });
    }
    if tier == ApprovalTier::Standing {
        let allowed = if tool_name == "exec.http" {
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            matches!(method.as_str(), "GET" | "HEAD")
        } else {
            tool_allows_standing(tool_name)
        };
        if !allowed {
            return Err(ApprovalTier::standing_forbidden_error(tool_name));
        }
    }
    Ok(())
}

/// 细粒度 `exec.http` 三维 ACL：域名 + 方法 + 路径前缀 + 写操作单次审批模式。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProxyAclPolicy {
    pub allowed_domains: Vec<String>,
    /// 空数组按 Fail-Closed 回退默认唯读 `["GET", "HEAD"]`，绝不默认放行写方法。
    pub allowed_methods: Vec<String>,
    /// 空数组回退根前缀 `"/"`（仅域名 + 方法 + 写审批三层仍强制；显式前缀按段边界匹配）。
    pub allowed_path_prefixes: Vec<String>,
    pub approval_mode: HttpApprovalMode,
}

impl Default for HttpProxyAclPolicy {
    fn default() -> Self {
        Self {
            allowed_domains: Vec::new(),
            allowed_methods: DEFAULT_HTTP_READONLY_METHODS
                .iter()
                .map(|m| m.to_string())
                .collect(),
            allowed_path_prefixes: vec!["/".to_string()],
            approval_mode: HttpApprovalMode::EachWrite,
        }
    }
}

impl HttpProxyAclPolicy {
    pub fn readonly_for_domains(allowed_domains: &[String]) -> Self {
        Self {
            allowed_domains: allowed_domains.to_vec(),
            ..Self::default()
        }
    }

    pub fn allows_method(&self, method: &str) -> bool {
        let upper = method.trim().to_ascii_uppercase();
        effective_allowed_methods(self).iter().any(|m| m == &upper)
    }
}

fn effective_allowed_methods(policy: &HttpProxyAclPolicy) -> Vec<String> {
    let mut out = Vec::new();
    for raw in &policy.allowed_methods {
        let upper = raw.trim().to_ascii_uppercase();
        if ALLOWED_HTTP_METHODS.contains(&upper.as_str()) && !out.contains(&upper) {
            out.push(upper);
        }
    }
    if out.is_empty() {
        return DEFAULT_HTTP_READONLY_METHODS
            .iter()
            .map(|m| m.to_string())
            .collect();
    }
    out
}

fn effective_allowed_path_prefixes(policy: &HttpProxyAclPolicy) -> Vec<String> {
    let cleaned: Vec<String> = policy
        .allowed_path_prefixes
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if cleaned.is_empty() {
        return vec!["/".to_string()];
    }
    cleaned
}

fn find_http_acl_node(node: &Value) -> Option<&Value> {
    match node {
        Value::Object(map) => {
            if let Some(acl) = map.get("http_acl") {
                if acl.is_object() {
                    return Some(acl);
                }
            }
            for value in map.values() {
                if let Some(found) = find_http_acl_node(value) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(find_http_acl_node),
        _ => None,
    }
}

/// 从实体属性中提取 `http_acl` 策略；未配置或畸形时严格回退默认唯读 + 写方法单次审批。
pub fn extract_http_acl_policy(attributes: &Value) -> HttpProxyAclPolicy {
    let allowed_domains = extract_entity_allowed_domains(attributes);
    let acl = find_http_acl_node(attributes).and_then(|v| v.as_object());
    let mut allowed_methods: Vec<String> = Vec::new();
    let mut allowed_path_prefixes: Vec<String> = Vec::new();
    let mut approval_mode = HttpApprovalMode::EachWrite;
    if let Some(acl) = acl {
        if let Some(items) = acl.get("allowed_methods").and_then(|v| v.as_array()) {
            for item in items {
                if let Some(raw) = item.as_str() {
                    let upper = raw.trim().to_ascii_uppercase();
                    if ALLOWED_HTTP_METHODS.contains(&upper.as_str())
                        && !allowed_methods.contains(&upper)
                    {
                        allowed_methods.push(upper);
                    }
                }
            }
        }
        if let Some(items) = acl.get("allowed_path_prefixes").and_then(|v| v.as_array()) {
            for item in items {
                if let Some(raw) = item.as_str() {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() && !allowed_path_prefixes.iter().any(|p| p == trimmed) {
                        allowed_path_prefixes.push(trimmed.to_string());
                    }
                }
            }
        }
        if let Some(raw_mode) = acl.get("approval_mode").and_then(|v| v.as_str()) {
            approval_mode = HttpApprovalMode::parse(raw_mode).unwrap_or(HttpApprovalMode::EachWrite);
        }
    }
    if allowed_methods.is_empty() {
        allowed_methods = DEFAULT_HTTP_READONLY_METHODS
            .iter()
            .map(|m| m.to_string())
            .collect();
    }
    if allowed_path_prefixes.is_empty() {
        allowed_path_prefixes.push("/".to_string());
    }
    HttpProxyAclPolicy {
        allowed_domains,
        allowed_methods,
        allowed_path_prefixes,
        approval_mode,
    }
}

fn http_path_forbidden(message: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::Forbidden,
        message: message.into(),
        detail: Some("MCP_HTTP_PATH_NOT_ALLOWED".to_string()),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_path_guarded(raw: &str) -> Result<String, IpcError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(http_path_forbidden(
                    "exec.http 路径包含非法百分号编码，按 Fail-Closed 拒绝",
                ));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| http_path_forbidden("exec.http 路径百分号编码非法"))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| http_path_forbidden("exec.http 路径百分号编码非法"))?;
            let decoded = (hi << 4) | lo;
            // 拒绝编码的 '.'、'/'、'\'、NUL 与控制字符（编码路径穿越 / 分隔符走私）
            if matches!(decoded, b'.' | b'/' | b'\\' | 0) || decoded < 0x20 {
                return Err(http_path_forbidden(
                    "exec.http 路径包含编码路径穿越或非法分隔符（%2e/%2f/%5c/%00），已硬拒",
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| http_path_forbidden("exec.http 路径包含非法 UTF-8 百分号编码"))
}

/// 防路径穿越规范化：拒绝 `\`、编码穿越、任意 `..` 段，归一化连续斜杠并返回纯路径（无 query）。
pub fn normalize_http_path_for_acl(path_and_query: &str) -> Result<String, IpcError> {
    let path_part = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if path_part.is_empty() {
        return Ok("/".to_string());
    }
    if path_part.contains('\\')
        || path_part
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(http_path_forbidden(
            "exec.http 路径包含反斜杠或控制字符，已硬拒",
        ));
    }
    let mut current = path_part.to_string();
    for _ in 0..3 {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode_path_guarded(&current)?;
        current = decoded;
    }
    if current.contains('\\')
        || current
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20)
    {
        return Err(http_path_forbidden(
            "exec.http 路径解码后包含反斜杠或控制字符，已硬拒",
        ));
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in current.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment.contains("..") {
            return Err(http_path_forbidden(
                "exec.http 路径包含 .. 路径穿越段，已硬拒",
            ));
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

pub fn normalize_http_path_prefix(raw_prefix: &str) -> Result<String, IpcError> {
    let trimmed = raw_prefix.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(http_path_forbidden(
            "exec.http allowed_path_prefixes 必须以 '/' 开头",
        ));
    }
    normalize_http_path_for_acl(trimmed)
}

/// 段边界前缀匹配：允许 `/v1/users` 匹配 `/v1/users` 与 `/v1/users/123`，拒绝 `/v1/users-admin`。
pub fn http_path_matches_prefix(normalized_path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == "/" {
        return true;
    }
    if normalized_path == normalized_prefix {
        return true;
    }
    normalized_path
        .strip_prefix(normalized_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn extract_acl_host_and_path(raw_url: &str) -> Result<(String, String), IpcError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(IpcError::validation_failed(
            "exec.http URL 不能为空且长度不得超过 2048 字节",
        ));
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let (authority, tail) = match without_scheme.find(['/', '?']) {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let raw_host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(IpcError::validation_failed("exec.http URL 缺少合法主机名"));
    }
    let path_and_query = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Ok((host, path_and_query))
}

/// `http_acl` 策略静态校验：`Standing`（`auto_readonly`）档位绝不允许配置写方法（Fail-Closed）。
pub fn methods_contain_write(methods: &[String]) -> bool {
    methods
        .iter()
        .any(|m| WRITE_HTTP_METHODS.iter().any(|w| w.eq_ignore_ascii_case(m.trim())))
}

pub fn validate_http_acl_policy_tier(policy: &HttpProxyAclPolicy) -> Result<(), IpcError> {
    if policy.approval_mode.approval_tier() == ApprovalTier::Standing {
        let has_write = effective_allowed_methods(policy)
            .iter()
            .any(|m| WRITE_HTTP_METHODS.contains(&m.as_str()));
        if has_write {
            return Err(ApprovalTier::standing_forbidden_error("含写方法的 http_acl"));
        }
    }
    Ok(())
}

/// 暴露 URL → `(规范化 host, path_and_query)` 供 `tool_handlers` 计算 `exec.http` 会话租约指纹。
pub fn http_acl_target_parts(url: &str) -> Result<(String, String), IpcError> {
    extract_acl_host_and_path(url)
}

/// 匹配请求路径命中的规范化白名单前缀（用于 `Session` 租约 `(host, method, path_prefix)` 指纹绑定）。
pub fn match_http_acl_path_prefix(
    path_and_query: &str,
    policy: &HttpProxyAclPolicy,
) -> Result<Option<String>, IpcError> {
    let normalized_path = normalize_http_path_for_acl(path_and_query)?;
    for raw_prefix in effective_allowed_path_prefixes(policy) {
        if let Ok(normalized_prefix) = normalize_http_path_prefix(&raw_prefix) {
            if http_path_matches_prefix(&normalized_path, &normalized_prefix) {
                return Ok(Some(normalized_prefix));
            }
        }
    }
    Ok(None)
}

/// `Session` 档位 HTTP 会话租约哈希：对 `(client_id, host, method, path_prefix)` 做规范化 SHA-256。
pub fn http_session_approval_hash(
    client_id: &str,
    host: &str,
    method: &str,
    path_prefix: &str,
) -> Result<String, IpcError> {
    let cid = client_id.trim();
    let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let norm_method = validate_method(method)?;
    let norm_prefix = normalize_http_path_prefix(path_prefix)?;
    if cid.is_empty() || norm_host.is_empty() {
        return Err(IpcError::invalid_argument(
            "http 会话租约指纹缺少 client_id 或 host",
        ));
    }
    let canonical = serde_json::to_string(&serde_json::json!({
        "client_id": cid,
        "host": norm_host,
        "method": norm_method,
        "path_prefix": norm_prefix,
    }))
    .map_err(|e| IpcError::storage(format!("序列化 HTTP 会话租约指纹失败: {e}")))?;
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// 进程内一次性内部接缝令牌（防止外部 MCP 客户端伪造 `control.provider` 内部管道动作）。
pub fn internal_control_hook_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut bytes = [0u8; 16];
        if getrandom::getrandom(&mut bytes).is_err() {
            // 极端熵源失败时退回时间+地址混合，仍不可由外部预测。
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            bytes = (nanos as u128).to_le_bytes();
        }
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    })
}

/// 统一 ACL 硬门禁（纯内存校验，必须在 DNS 解析 / TCP 建连之前调用）。
pub fn assert_http_acl_allowed(
    method: &str,
    target_host: &str,
    path_and_query: &str,
    policy: &HttpProxyAclPolicy,
    explicit_write_approved: bool,
) -> Result<String, IpcError> {
    assert_http_acl_allowed_with_session(
        method,
        target_host,
        path_and_query,
        policy,
        explicit_write_approved,
        false,
    )
}

/// 统一 ACL 硬门禁（含 `Session` 档位会话租约命中标记）。
pub fn assert_http_acl_allowed_with_session(
    method: &str,
    target_host: &str,
    path_and_query: &str,
    policy: &HttpProxyAclPolicy,
    explicit_write_approved: bool,
    session_lease_matched: bool,
) -> Result<String, IpcError> {
    let clean_method = validate_method(method)?;
    assert_host_matches_whitelist(target_host, &policy.allowed_domains)?;

    if !policy.allows_method(&clean_method) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!("HTTP 方法 {clean_method} 不在实体 exec.http ACL 允许列表内"),
            detail: Some("MCP_HTTP_METHOD_NOT_ALLOWED".to_string()),
        });
    }

    let is_write = WRITE_HTTP_METHODS.contains(&clean_method.as_str());
    match policy.approval_mode.approval_tier() {
        ApprovalTier::Standing => {
            if is_write {
                // 既有回归契约（http_acl_persistence_e2e）：只读策略在运行时以 ReadOnlyAuto 消息硬拒写方法
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: format!("只读策略 ReadOnlyAuto 禁止写方法 {clean_method}"),
                    detail: Some("MCP_HTTP_METHOD_NOT_ALLOWED".to_string()),
                });
            }
        }
        ApprovalTier::Session => {
            if !session_lease_matched && !explicit_write_approved {
                // 既有回归契约（http_acl_persistence_e2e）：session 档位未获租约/显式审批时保持 EachAll 文案与写审批子码
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: format!(
                        "策略 EachAll（Session 租约）要求本次显式单次审批或命中绑定租约 ({clean_method})"
                    ),
                    detail: Some("MCP_HTTP_WRITE_APPROVAL_REQUIRED".to_string()),
                });
            }
        }
        ApprovalTier::Each => {
            if is_write && !explicit_write_approved {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: format!(
                        "写方法 {clean_method} 需要本次显式单次审批 (explicit_write_approved=true)"
                    ),
                    detail: Some("MCP_HTTP_WRITE_APPROVAL_REQUIRED".to_string()),
                });
            }
        }
    }

    let normalized_path = normalize_http_path_for_acl(path_and_query)?;
    if match_http_acl_path_prefix(path_and_query, policy)?.is_some() {
        return Ok(normalized_path);
    }
    Err(http_path_forbidden(format!(
        "请求路径 {normalized_path} 不在 allowed_path_prefixes 段边界白名单内"
    )))
}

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

/// 执行域锁定 HTTPS 凭据注入代理请求（向后兼容入口：按默认唯读 ACL `GET/HEAD` 收口）。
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
    let policy = HttpProxyAclPolicy::readonly_for_domains(allowed_domains);
    execute_domain_locked_http_with_acl(
        method,
        url,
        &policy,
        header_name,
        header_prefix,
        secret,
        body,
        active_mail_otps,
        false,
    )
}

/// 执行带细粒度域名 + 方法 + 路径前缀 + 三档正交审批 ACL 的域锁定 HTTPS 凭据注入代理。
/// ACL 拒绝发生在 DNS 解析与 TCP 建连之前，保证被拒请求零网络连接建立。
#[allow(clippy::too_many_arguments)]
pub fn execute_domain_locked_http_with_acl(
    method: &str,
    url: &str,
    policy: &HttpProxyAclPolicy,
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
    explicit_write_approved: bool,
) -> Result<Value, IpcError> {
    execute_domain_locked_http_with_acl_session(
        method,
        url,
        policy,
        header_name,
        header_prefix,
        secret,
        body,
        active_mail_otps,
        explicit_write_approved,
        false,
    )
}

/// 同 `execute_domain_locked_http_with_acl`，额外携带 `Session` 档位会话租约命中标记。
#[allow(clippy::too_many_arguments)]
pub fn execute_domain_locked_http_with_acl_session(
    method: &str,
    url: &str,
    policy: &HttpProxyAclPolicy,
    header_name: &str,
    header_prefix: &str,
    secret: &Zeroizing<String>,
    body: Option<&str>,
    active_mail_otps: &[Zeroizing<String>],
    explicit_write_approved: bool,
    session_lease_matched: bool,
) -> Result<Value, IpcError> {
    let clean_method = validate_method(method)?;
    let clean_header = validate_header_name(header_name)?;
    // 先执行三维 ACL 硬门禁（不依赖 DNS/SSRF 校验，确保被拒请求在任何网络动作前硬拒）：
    // 域名 -> 方法 -> 三档正交审批（Standing/Session/Each）-> 路径穿越防护与段边界前缀匹配
    let (acl_host, acl_path_and_query) = extract_acl_host_and_path(url)?;
    let _normalized_path = assert_http_acl_allowed_with_session(
        &clean_method,
        &acl_host,
        &acl_path_and_query,
        policy,
        explicit_write_approved,
        session_lease_matched,
    )?;
    let target = net_probe::validate_public_https_url(url)?;
    if target.host != acl_host {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "exec.http URL 主机解析结果与 ACL 校验主机不一致，按 Fail-Closed 拒绝"
                .to_string(),
            detail: Some("MCP_HTTP_DOMAIN_NOT_ALLOWED".to_string()),
        });
    }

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

#[cfg(test)]
mod adv20_http_acl_tests {
    use super::*;

    fn readonly_path_policy() -> HttpProxyAclPolicy {
        HttpProxyAclPolicy {
            allowed_domains: vec!["api.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "HEAD".to_string()],
            allowed_path_prefixes: vec!["/v1/read".to_string()],
            approval_mode: HttpApprovalMode::EachWrite,
        }
    }

    #[test]
    fn adv20_http_proxy_matrix_1_default_readonly_blocks_all_write_methods_zero_tcp() {
        let policy = HttpProxyAclPolicy::readonly_for_domains(&["api.example.com".to_string()]);
        assert_eq!(policy.allowed_methods, vec!["GET", "HEAD"]);
        assert_eq!(policy.approval_mode, HttpApprovalMode::EachWrite);
        assert_eq!(
            assert_http_acl_allowed("GET", "api.example.com", "/v1/anything", &policy, false)
                .unwrap(),
            "/v1/anything"
        );
        let secret = Zeroizing::new("sk_test_PlaceholderNeverReal123456".to_string());
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let err =
                assert_http_acl_allowed(method, "api.example.com", "/v1/anything", &policy, true)
                    .unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_METHOD_NOT_ALLOWED"));

            // 使用不可解析的 .invalid 域名：若未在 DNS/TCP 前硬拒会得到 storage 错误，证明零网络建立
            let early = execute_domain_locked_http_with_acl(
                method,
                "https://adv20-nonexistent.invalid/v1/anything",
                &policy,
                "Authorization",
                "Bearer ",
                &secret,
                None,
                &[],
                true,
            )
            .unwrap_err();
            assert_eq!(early.code, IpcErrorCode::Forbidden);
            assert_eq!(early.detail.as_deref(), Some("MCP_HTTP_DOMAIN_NOT_ALLOWED"));

            let policy_same_host = HttpProxyAclPolicy::readonly_for_domains(&[
                "adv20-nonexistent.invalid".to_string(),
            ]);
            let early2 = execute_domain_locked_http_with_acl(
                method,
                "https://adv20-nonexistent.invalid/v1/anything",
                &policy_same_host,
                "Authorization",
                "Bearer ",
                &secret,
                None,
                &[],
                true,
            )
            .unwrap_err();
            assert_eq!(early2.code, IpcErrorCode::Forbidden);
            assert_eq!(early2.detail.as_deref(), Some("MCP_HTTP_METHOD_NOT_ALLOWED"));

            // 向后兼容旧入口也收口到默认唯读 ACL，不得再放行写方法
            let legacy = execute_domain_locked_http(
                method,
                "https://adv20-nonexistent.invalid/v1/anything",
                &["adv20-nonexistent.invalid".to_string()],
                "Authorization",
                "Bearer ",
                &secret,
                None,
                &[],
            )
            .unwrap_err();
            assert_eq!(legacy.code, IpcErrorCode::Forbidden);
            assert_eq!(legacy.detail.as_deref(), Some("MCP_HTTP_METHOD_NOT_ALLOWED"));
        }
    }

    #[test]
    fn adv20_http_proxy_acl_denials_preempt_ssrf_and_local_tcp_accept() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let secret = Zeroizing::new("sk_test_PlaceholderNeverReal123456".to_string());
        let policy = HttpProxyAclPolicy::readonly_for_domains(&["127.0.0.1".to_string()]);
        let url = format!("https://127.0.0.1:{port}/v1/read");

        let write_err = execute_domain_locked_http_with_acl(
            "DELETE",
            &url,
            &policy,
            "Authorization",
            "Bearer ",
            &secret,
            None,
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(write_err.code, IpcErrorCode::Forbidden);
        assert_eq!(
            write_err.detail.as_deref(),
            Some("MCP_HTTP_METHOD_NOT_ALLOWED")
        );
        assert!(matches!(
            listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));

        let path_policy = HttpProxyAclPolicy {
            allowed_path_prefixes: vec!["/v1/read".to_string()],
            ..policy.clone()
        };
        let path_err = execute_domain_locked_http_with_acl(
            "GET",
            &format!("https://127.0.0.1:{port}/v1/admin"),
            &path_policy,
            "Authorization",
            "Bearer ",
            &secret,
            None,
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(path_err.code, IpcErrorCode::Forbidden);
        assert_eq!(path_err.detail.as_deref(), Some("MCP_HTTP_PATH_NOT_ALLOWED"));
        assert!(matches!(
            listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));

        // 合法只读 ACL 通过后仍必须被反 SSRF 拦截私网/回环目标，绝不建立 TCP
        let ssrf_err = execute_domain_locked_http_with_acl(
            "GET",
            &url,
            &path_policy,
            "Authorization",
            "Bearer ",
            &secret,
            None,
            &[],
            false,
        )
        .unwrap_err();
        assert_ne!(ssrf_err.code, IpcErrorCode::Forbidden);
        assert!(matches!(
            listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn adv20_http_proxy_matrix_2_path_prefix_blocks_traversal_and_boundary_bypass() {
        let policy = readonly_path_policy();
        for blocked in [
            "/v1/admin",
            "/v1/read-secret",
            "/v1/read/../admin",
            "/v1/read/%2e%2e/admin",
            "/v1/read/%2E%2E/admin",
            "/v1/read/%252e%252e/admin",
            "/v1/read/..%2fadmin",
            "/v1/read/..\\admin",
            "/v1/read/..",
        ] {
            let err = assert_http_acl_allowed("GET", "api.example.com", blocked, &policy, false)
                .unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden, "path={blocked}");
            assert_eq!(
                err.detail.as_deref(),
                Some("MCP_HTTP_PATH_NOT_ALLOWED"),
                "path={blocked}"
            );
        }
        for allowed in [
            "/v1/read",
            "/v1/read/123",
            "/v1/read?x=1",
            "/v1//read///sub",
            "/v1/read/",
        ] {
            let normalized =
                assert_http_acl_allowed("GET", "api.example.com", allowed, &policy, false)
                    .unwrap_or_else(|e| panic!("path {allowed} should be allowed: {e:?}"));
            assert!(normalized == "/v1/read" || normalized.starts_with("/v1/read/"));
        }
        // 用户显式声明 /v1/users 必须拒绝 /v1/users-admin
        let users_policy = HttpProxyAclPolicy {
            allowed_domains: vec!["api.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "HEAD".to_string()],
            allowed_path_prefixes: vec!["/v1/users".to_string()],
            approval_mode: HttpApprovalMode::EachWrite,
        };
        assert!(assert_http_acl_allowed(
            "GET",
            "api.example.com",
            "/v1/users/123",
            &users_policy,
            false
        )
        .is_ok());
        let err = assert_http_acl_allowed(
            "GET",
            "api.example.com",
            "/v1/users-admin",
            &users_policy,
            false,
        )
        .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_PATH_NOT_ALLOWED"));
    }

    #[test]
    fn adv20_http_proxy_matrix_3_write_requires_single_explicit_approval() {
        let policy = HttpProxyAclPolicy {
            allowed_domains: vec!["api.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "HEAD".to_string(), "POST".to_string()],
            allowed_path_prefixes: vec!["/v1/read".to_string()],
            approval_mode: HttpApprovalMode::EachWrite,
        };
        let secret = Zeroizing::new("sk_test_PlaceholderNeverReal123456".to_string());
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let err = assert_http_acl_allowed(method, "api.example.com", "/v1/read/1", &policy, false)
                .unwrap_err();
            if method == "POST" {
                assert_eq!(err.code, IpcErrorCode::Forbidden);
                assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_WRITE_APPROVAL_REQUIRED"));
            } else {
                assert_eq!(err.code, IpcErrorCode::Forbidden);
                assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_METHOD_NOT_ALLOWED"));
            }
        }
        let err = execute_domain_locked_http_with_acl(
            "POST",
            "https://adv20-nonexistent.invalid/v1/read/1",
            &policy,
            "Authorization",
            "Bearer ",
            &secret,
            Some("{}"),
            &[],
            false,
        )
        .unwrap_err();
        // 域名不等先拒：构造同域策略验证审批缺失硬拒
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_DOMAIN_NOT_ALLOWED"));
        let same_host = HttpProxyAclPolicy {
            allowed_domains: vec!["adv20-nonexistent.invalid".to_string()],
            ..policy.clone()
        };
        let err = execute_domain_locked_http_with_acl(
            "POST",
            "https://adv20-nonexistent.invalid/v1/read/1",
            &same_host,
            "Authorization",
            "Bearer ",
            &secret,
            Some("{}"),
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_WRITE_APPROVAL_REQUIRED"));

        // 域名 + 方法 + 路径前缀 + 单次审批四者全命中才放行
        assert_eq!(
            assert_http_acl_allowed("POST", "api.example.com", "/v1/read/1", &policy, true)
                .unwrap(),
            "/v1/read/1"
        );
        assert_eq!(
            assert_http_acl_allowed("GET", "api.example.com", "/v1/read", &policy, false).unwrap(),
            "/v1/read"
        );
        // 审批通过但路径越权仍硬拒
        let path_err =
            assert_http_acl_allowed("POST", "api.example.com", "/v1/read-secret", &policy, true)
                .unwrap_err();
        assert_eq!(path_err.detail.as_deref(), Some("MCP_HTTP_PATH_NOT_ALLOWED"));

        // Session（DB `session`）：未命中会话租约时连 GET 也必须显式审批；命中租约或显式审批可放行
        let session_policy = HttpProxyAclPolicy {
            approval_mode: HttpApprovalMode::EachAll,
            ..policy.clone()
        };
        let err = assert_http_acl_allowed("GET", "api.example.com", "/v1/read", &session_policy, false)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_WRITE_APPROVAL_REQUIRED"));
        assert!(err.message.contains("EachAll"), "message={}", err.message);
        assert!(assert_http_acl_allowed("GET", "api.example.com", "/v1/read", &session_policy, true)
            .is_ok());
        assert!(assert_http_acl_allowed_with_session(
            "GET",
            "api.example.com",
            "/v1/read",
            &session_policy,
            false,
            true,
        )
        .is_ok());
        assert!(assert_http_acl_allowed_with_session(
            "POST",
            "api.example.com",
            "/v1/read/1",
            &session_policy,
            false,
            true,
        )
        .is_ok());

        // Standing（DB `auto_readonly`）：
        // 1) 静态校验层：含写方法的 standing 配置一律 ValidationFailed(STANDING_FORBIDDEN_FOR_MUTATION)
        // 2) 运行时门禁：保持既有 ReadOnlyAuto 文案 + MCP_HTTP_METHOD_NOT_ALLOWED 硬拒写方法（兼容 e2e 回归）
        let standing_with_write = HttpProxyAclPolicy {
            approval_mode: HttpApprovalMode::ReadOnlyAuto,
            ..policy.clone()
        };
        let tier_err = validate_http_acl_policy_tier(&standing_with_write).unwrap_err();
        assert_eq!(tier_err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(
            tier_err.detail.as_deref(),
            Some(STANDING_FORBIDDEN_FOR_MUTATION)
        );
        let err = assert_http_acl_allowed(
            "POST",
            "api.example.com",
            "/v1/read",
            &standing_with_write,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_METHOD_NOT_ALLOWED"));
        assert!(err.message.contains("ReadOnlyAuto"), "message={}", err.message);

        // Standing + 纯只读方法：GET 免弹放行
        let standing_readonly = HttpProxyAclPolicy {
            approval_mode: HttpApprovalMode::ReadOnlyAuto,
            allowed_domains: vec!["api.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "HEAD".to_string()],
            allowed_path_prefixes: vec!["/v1/read".to_string()],
        };
        assert!(assert_http_acl_allowed(
            "GET",
            "api.example.com",
            "/v1/read",
            &standing_readonly,
            false,
        )
        .is_ok());
    }

    #[test]
    fn approval_tier_standing_forbidden_for_mutation_and_session_hash_binding() {
        // 写/执行/代登/支付工具试图置为 standing 一律硬拒 STANDING_FORBIDDEN_FOR_MUTATION
        for tool in [
            "vault.stage",
            "payment.spend_request",
            "exec.cli",
            "vault.browser_autofill",
            "vault.propose_change",
            "session.register",
        ] {
            let err = assert_tool_approval_tier(tool, ApprovalTier::Standing, &json!({}))
                .expect_err("standing must be forbidden for mutation tool");
            assert_eq!(err.code, IpcErrorCode::ValidationFailed, "{tool}");
            assert_eq!(
                err.detail.as_deref(),
                Some(STANDING_FORBIDDEN_FOR_MUTATION),
                "{tool}"
            );
        }
        // exec.http 写方法与 standing 组合也硬拒；只读 GET 允许 standing
        let err = assert_tool_approval_tier(
            "exec.http",
            ApprovalTier::Standing,
            &json!({ "method": "POST" }),
        )
        .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some(STANDING_FORBIDDEN_FOR_MUTATION));
        assert!(assert_tool_approval_tier(
            "exec.http",
            ApprovalTier::Standing,
            &json!({ "method": "GET" }),
        )
        .is_ok());
        // L0 唯读查询允许 standing
        assert!(assert_tool_approval_tier(
            "vault.query",
            ApprovalTier::Standing,
            &json!({})
        )
        .is_ok());
        // each 永久锁死：vault.stage / payment.spend_request / vault.browser_autofill 禁止 session 降级
        for tool in ["vault.stage", "payment.spend_request", "vault.browser_autofill"] {
            let err = assert_tool_approval_tier(tool, ApprovalTier::Session, &json!({}))
                .expect_err("each-locked tool must reject session");
            assert_eq!(err.detail.as_deref(), Some(EACH_APPROVAL_REQUIRED), "{tool}");
        }

        // 会话租约哈希：同一 (client,host,method,path_prefix) 稳定，任一维变化即不同
        let h1 = http_session_approval_hash("client-a", "API.Example.com", "get", "/v1/read")
            .unwrap();
        let h2 = http_session_approval_hash("client-a", "api.example.com.", "GET", "/v1/read/")
            .unwrap();
        assert_eq!(h1, h2, "normalized tuple must hash identically");
        assert_eq!(h1.len(), 64);
        let h_other_method =
            http_session_approval_hash("client-a", "api.example.com", "POST", "/v1/read")
                .unwrap();
        let h_other_prefix =
            http_session_approval_hash("client-a", "api.example.com", "GET", "/v1/users")
                .unwrap();
        let h_other_host =
            http_session_approval_hash("client-a", "evil.example.com", "GET", "/v1/read")
                .unwrap();
        let h_other_client =
            http_session_approval_hash("client-b", "api.example.com", "GET", "/v1/read")
                .unwrap();
        for other in [
            h_other_method,
            h_other_prefix,
            h_other_host,
            h_other_client,
        ] {
            assert_ne!(h1, other, "lease hash must bind every tuple dimension");
        }
    }

    #[test]
    fn adv20_http_proxy_entity_attributes_acl_extraction_defaults_fail_closed() {
        let attrs = json!({
            "login_url": "https://api.example.com/v1",
            "http_acl": {
                "allowed_methods": ["get", "POST"],
                "allowed_path_prefixes": ["/v1/read", "/v1/users"],
                "approval_mode": "each"
            }
        });
        let policy = extract_http_acl_policy(&attrs);
        assert_eq!(policy.allowed_domains, vec!["api.example.com"]);
        assert_eq!(policy.allowed_methods, vec!["GET", "POST"]);
        assert_eq!(policy.allowed_path_prefixes, vec!["/v1/read", "/v1/users"]);
        assert_eq!(policy.approval_mode, HttpApprovalMode::EachWrite);

        // 未配置 http_acl：默认唯读 + 写方法每次审批 + 根路径前缀
        let default_policy = extract_http_acl_policy(&json!({
            "api_url": "https://api.example.com"
        }));
        assert_eq!(default_policy.allowed_methods, vec!["GET", "HEAD"]);
        assert_eq!(default_policy.allowed_path_prefixes, vec!["/"]);
        assert_eq!(default_policy.approval_mode, HttpApprovalMode::EachWrite);

        // 空方法数组按 Fail-Closed 回退默认唯读
        let empty_methods = extract_http_acl_policy(&json!({
            "domain": "api.example.com",
            "http_acl": { "allowed_methods": [], "approval_mode": "unknown-mode" }
        }));
        assert_eq!(empty_methods.allowed_methods, vec!["GET", "HEAD"]);
        assert_eq!(empty_methods.approval_mode, HttpApprovalMode::EachWrite);

        // 非法/不支持的方法与畸形前缀不得放宽默认策略
        let bad_methods = extract_http_acl_policy(&json!({
            "domain": "api.example.com",
            "http_acl": { "allowed_methods": ["TRACE", "CONNECT"], "allowed_path_prefixes": ["v1/read"] }
        }));
        assert_eq!(bad_methods.allowed_methods, vec!["GET", "HEAD"]);
        let err = assert_http_acl_allowed("GET", "api.example.com", "/v1/read", &bad_methods, false)
            .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_PATH_NOT_ALLOWED"));
    }
}
