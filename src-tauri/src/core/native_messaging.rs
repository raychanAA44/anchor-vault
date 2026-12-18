//! 零网络伴生浏览器扩展 Native Messaging 宿主帧处理器（Wave R2 · Slice R2-4）。
//!
//! 协议契约（与 `packages/browser-bridge/src/protocol.js` 100% 同构）：
//! * 传输帧：`[len: u32 LE][UTF-8 JSON payload]`，单帧硬上限 `MAX_NATIVE_FRAME_BYTES = 65_536`（64 KiB）；
//! * 白名单指令：仅允许 `ping`、`query_domain`、`request_fill` 三类只读/用户显式点击单次填充操作；
//! * 安全门禁：
//!   - 锁屏态：`query_domain` 与 `request_fill` 必返 `IpcErrorCode::CryptoLocked`；
//!   - `full` 全防窥态：`request_fill` 必返 `IpcErrorCode::ValidationFailed` + `detail: PRIVACY_MASK_BLOCKED`；
//!   - 严禁写库、严禁绕过 `staging_proposals`、严禁读取浏览器 Cookies 或调用 DPAPI；
//!   - 全部未知或写入类指令一律返回 `IpcErrorCode::Forbidden`；
//!   - 零网络套接字（ADV-01）。

use std::io::{Read, Write};

use rusqlite::params;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::entities::{EntityAttributes, UsageAction, UsageContext, UsageKind};
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{IpcError, IpcErrorCode, RecordUsageEventRequest};
use crate::runtime::VaultRuntime;

/// Native Messaging 单帧负载硬上限（64 KiB，远低于浏览器 1 MiB 上限）。
pub const MAX_NATIVE_FRAME_BYTES: usize = 65_536;

/// Native Messaging 协议版本号。
pub const NATIVE_PROTOCOL_VERSION: u8 = 1;

/// 常见公共后缀（含共享托管多租户边界），用于零依赖 eTLD+1 归约（与 `protocol.js` 同构）。
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "s3.amazonaws.com", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn",
    "gov.cn", "co.jp", "ne.jp", "or.jp", "com.au", "net.au", "org.au", "com.hk", "com.tw",
    "com.sg", "co.kr", "com.br", "github.io", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net",
    "cloudfront.net",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeMaskingMode {
    Full,
    Balanced,
    Off,
}

impl From<V6MaskingMode> for NativeMaskingMode {
    fn from(mode: V6MaskingMode) -> Self {
        match mode {
            V6MaskingMode::Full => Self::Full,
            V6MaskingMode::Balanced => Self::Balanced,
            V6MaskingMode::Off => Self::Off,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `query_domain` 返回的非敏感展示摘要（严禁包含密码、CVV、TOTP 等任何密料字段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAccountSummary {
    pub entity_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_l0: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_display: Option<String>,
    pub domain: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_totp: bool,
}

/// `request_fill` 返回的单次显式填充载荷（内存自动清零，Debug 全脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NativeFillPayload {
    pub entity_id: String,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for NativeFillPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeFillPayload")
            .field("entity_id", &self.entity_id)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeResponse {
    pub ok: bool,
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masking_mode: Option<NativeMaskingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<NativeAccountSummary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<NativeFillPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill: Option<crate::core::agentic_autofill::PendingBrowserFill>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl NativeResponse {
    pub fn err(op: Option<&str>, error: IpcError) -> Self {
        Self {
            ok: false,
            version: NATIVE_PROTOCOL_VERSION,
            op: op.map(ToString::to_string),
            status: None,
            message: None,
            locked: None,
            masking_mode: None,
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            error: Some(error),
        }
    }
}

/// 受锁态与全防窥门控的 Native Messaging 金库提供方抽象。
pub trait NativeMessagingVaultProvider {
    fn is_unlocked(&self) -> bool;
    fn masking_mode(&self) -> NativeMaskingMode;
    fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError>;
    fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError>;
    fn wake_desktop(&self, _reason: Option<&str>) -> Result<(), IpcError> {
        Ok(())
    }
}

/// 规范化输入域名或 URL，剥离 scheme、凭据、端口、路径、query 与 fragment。
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        &trimmed[idx + 3..]
    } else if trimmed.contains(':') && !trimmed.contains('/') {
        // 允许 host:port，拒绝 mailto:/javascript:/data: 等非 HTTP 伪协议
        let prefix = trimmed.split(':').next().unwrap_or("");
        let rest = trimmed.split(':').nth(1).unwrap_or("");
        if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) || prefix.is_empty() {
            return None;
        }
        trimmed
    } else {
        trimmed
    };

    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(host)
}

/// 从已规范化的 host 提取 eTLD+1 归约键（与 `protocol.js` 同构）。
pub fn extract_etld1(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    // S3 虚拟主机端点（s3.amazonaws.com / s3.<region> / dualstack / s3-<region> /
    // website / .com.cn 及带点桶）以完整主机为租户键，不同 bucket/region/alias 不归一为同一站；
    // 未知 amazonaws S3 形态 fail-closed 同样保留完整主机。
    let aws_root = if labels.len() >= 3
        && labels[labels.len() - 3] == "amazonaws"
        && labels[labels.len() - 2] == "com"
        && labels[labels.len() - 1] == "cn"
    {
        3
    } else if labels.len() >= 2
        && labels[labels.len() - 2] == "amazonaws"
        && labels[labels.len() - 1] == "com"
    {
        2
    } else {
        0
    };
    if aws_root > 0
        && labels[..labels.len() - aws_root]
            .iter()
            .any(|l| l.starts_with("s3"))
    {
        return host.to_string();
    }
    for suffix in MULTI_PART_PUBLIC_SUFFIXES {
        let n = suffix.matches('.').count() + 1;
        if labels.len() >= n {
            let tail = labels[labels.len() - n..].join(".");
            if tail == *suffix {
                if labels.len() == n {
                    return host.to_string();
                }
                return format!("{}.{}", labels[labels.len() - n - 1], tail);
            }
        }
    }
    if labels.len() <= 2 {
        return host.to_string();
    }
    format!(
        "{}.{}",
        labels[labels.len() - 2],
        labels[labels.len() - 1]
    )
}

/// 判断两个已规范化域名是否属于同一主机或同一 eTLD+1 站点。
pub fn domains_match(candidate_host: &str, query_host: &str) -> bool {
    candidate_host == query_host || extract_etld1(candidate_host) == extract_etld1(query_host)
}

/// 将任意可序列化消息编码为 Native Messaging 帧：`[len: u32 LE][UTF-8 JSON]`。
pub fn encode_native_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    let json_bytes = serde_json::to_vec(msg)
        .map_err(|e| IpcError::invalid_argument(format!("Native Messaging JSON 编码失败: {e}")))?;
    if json_bytes.is_empty() || json_bytes.len() > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧体超过 64 KiB 上限: {} bytes",
            json_bytes.len()
        )));
    }
    let mut frame = Vec::with_capacity(4 + json_bytes.len());
    frame.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    frame.extend_from_slice(&json_bytes);
    Ok(frame)
}

/// 解码完整 Native Messaging 帧：`[len: u32 LE][UTF-8 JSON]`，严格校验 `<= 64 KiB`。
pub fn decode_native_frame(frame: &[u8]) -> Result<serde_json::Value, IpcError> {
    if frame.len() < 5 {
        return Err(IpcError::invalid_argument("Native Messaging 帧长度不足"));
    }
    let declared = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    if frame.len() != 4 + declared {
        return Err(IpcError::invalid_argument(format!(
            "Native Messaging 帧声明长度 {declared} 与实际载荷长度 {} 不匹配",
            frame.len() - 4
        )));
    }
    let payload_str = std::str::from_utf8(&frame[4..])
        .map_err(|_| IpcError::invalid_argument("Native Messaging 帧不是有效的 UTF-8"))?;
    let value: serde_json::Value = serde_json::from_str(payload_str)
        .map_err(|_| IpcError::invalid_argument("Native Messaging 帧不是有效的 JSON"))?;
    if !value.is_object() {
        return Err(IpcError::invalid_argument("Native Messaging 载荷必须为 JSON 对象"));
    }
    Ok(value)
}

/// 从字节流读取一条 `u32 LE` + UTF-8 JSON 帧，先校验长度再分配内存以防 OOM。
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<serde_json::Value, IpcError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| IpcError::invalid_argument(format!("读取 Native Messaging 帧头失败: {e}")))?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    let mut buf = vec![0u8; 4 + declared];
    buf[..4].copy_from_slice(&header);
    reader
        .read_exact(&mut buf[4..])
        .map_err(|e| IpcError::invalid_argument(format!("读取 Native Messaging 帧体失败: {e}")))?;
    decode_native_frame(&buf)
}

/// 向字节流写入一条 `u32 LE` + UTF-8 JSON 帧。
pub fn write_native_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), IpcError> {
    let frame = encode_native_frame(msg)?;
    writer
        .write_all(&frame)
        .map_err(|e| IpcError::storage(format!("写入 Native Messaging 帧失败: {e}")))?;
    writer
        .flush()
        .map_err(|e| IpcError::storage(format!("刷新 Native Messaging 输出流失败: {e}")))
}

/// 处理已解析的 Native Messaging 请求 JSON 对象（严格门控：锁态 / 全防窥 / 白名单指令）。
pub fn handle_native_request_value<P: NativeMessagingVaultProvider>(
    provider: &P,
    req: &serde_json::Value,
) -> NativeResponse {
    let Some(obj) = req.as_object() else {
        return NativeResponse::err(None, IpcError::invalid_argument("请求必须为 JSON 对象"));
    };
    let req_id = obj.get("req_id").cloned();
    let Some(op) = obj.get("op").and_then(|v| v.as_str()) else {
        let mut resp = NativeResponse::err(None, IpcError::invalid_argument("缺少必填字段 op"));
        resp.req_id = req_id;
        return resp;
    };

    let mut resp = match op {
        "ping" => NativeResponse {
            ok: true,
            version: NATIVE_PROTOCOL_VERSION,
            op: Some("ping".to_string()),
            status: Some(if !provider.is_unlocked() {
                "vault_locked"
            } else if provider.masking_mode() == NativeMaskingMode::Full {
                "privacy_mask_full"
            } else {
                "ready"
            }.to_string()),
            message: None,
            locked: Some(!provider.is_unlocked()),
            masking_mode: Some(provider.masking_mode()),
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            error: None,
        },
        "status_probe" => {
            let (st, msg) = if !provider.is_unlocked() {
                ("vault_locked", "金库已锁定，无法读取当前网站凭据")
            } else if provider.masking_mode() == NativeMaskingMode::Full {
                ("privacy_mask_full", "公共防窥模式已开启，已暂停网页自动填充")
            } else {
                ("ready", "已连接 Anchor Vault 桌面端")
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("status_probe".to_string()),
                status: Some(st.to_string()),
                message: Some(msg.to_string()),
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: None,
                req_id: None,
                error: None,
            }
        }
        "wake_desktop" => {
            let reason = obj.get("reason").and_then(|v| v.as_str());
            match provider.wake_desktop(reason) {
                Ok(()) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("wake_desktop".to_string()),
                    status: Some("woken".to_string()),
                    message: Some("已唤起 Anchor Vault 桌面端".to_string()),
                    locked: Some(!provider.is_unlocked()),
                    masking_mode: Some(provider.masking_mode()),
                    items: None,
                    fill: None,
                    autofill: None,
                    req_id: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("wake_desktop"), err),
            }
        }
        "page_probe" => {
            let Some(nonce) = obj.get("page_nonce").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                let mut r = NativeResponse::err(Some("page_probe"), IpcError::invalid_argument("page_probe 缺少 page_nonce"));
                r.req_id = req_id;
                return r;
            };
            let actual_url = obj.get("actual_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let actual_host = obj.get("actual_host").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_https = obj.get("is_https").and_then(|v| v.as_bool()).unwrap_or(false);
            let is_top_frame = obj.get("is_top_frame").and_then(|v| v.as_bool()).unwrap_or(false);
            let has_hidden_trap_fields = obj.get("has_hidden_trap_fields").and_then(|v| v.as_bool()).unwrap_or(false);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            crate::core::agentic_autofill::record_page_probe(
                crate::core::agentic_autofill::BrowserPageProbe {
                    page_nonce: nonce.to_string(),
                    actual_url,
                    actual_host,
                    is_https,
                    is_top_frame,
                    has_hidden_trap_fields,
                    captured_at_ms: now_ms,
                },
            );
            let pending_fill = if provider.is_unlocked() && provider.masking_mode() != NativeMaskingMode::Full {
                crate::core::agentic_autofill::take_approved_fill_for_browser()
            } else {
                None
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("page_probe".to_string()),
                status: Some("recorded".to_string()),
                message: None,
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: pending_fill,
                req_id: None,
                error: None,
            }
        }
        "poll_autofill" => {
            let wait_ms = obj.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0).min(25_000);
            let pending_fill = if provider.is_unlocked() && provider.masking_mode() != NativeMaskingMode::Full {
                crate::core::agentic_autofill::wait_approved_fill_for_browser(wait_ms)
            } else {
                None
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("poll_autofill".to_string()),
                status: Some(if pending_fill.is_some() { "fill_ready" } else { "idle" }.to_string()),
                message: None,
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: pending_fill,
                req_id: None,
                error: None,
            }
        }
        "query_domain" => {
            if !provider.is_unlocked() {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::crypto_locked("金库已锁定，拒绝域名匹配查询"),
                );
                r.req_id = req_id;
                return r;
            }
            let Some(raw_domain) = obj.get("domain").and_then(|v| v.as_str()) else {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::invalid_argument("query_domain 缺少 domain 字段"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(domain) = normalize_domain(raw_domain) else {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::validation_failed("domain 格式非法或不受支持"),
                );
                r.req_id = req_id;
                return r;
            };
            match provider.query_domain(&domain) {
                Ok(items) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("query_domain".to_string()),
                    locked: Some(false),
                    masking_mode: Some(provider.masking_mode()),
                    items: Some(items),
                    fill: None,
                    status: None,
                    message: None,
                    autofill: None,
                    req_id: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("query_domain"), err),
            }
        }
        "request_fill" => {
            if !provider.is_unlocked() {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::crypto_locked("金库已锁定，拒绝凭证填充请求"),
                );
                r.req_id = req_id;
                return r;
            }
            if provider.masking_mode() == NativeMaskingMode::Full {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError {
                        code: IpcErrorCode::ValidationFailed,
                        message: "full 掩码模式下禁止明文操作: native_fill".to_string(),
                        detail: Some(
                            "PRIVACY_MASK_BLOCKED; sensitive_action=native_fill; masking_mode=full"
                                .to_string(),
                        ),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            let Some(entity_id) = obj
                .get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少有效的 entity_id"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(raw_domain) = obj.get("domain").and_then(|v| v.as_str()) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少 domain 字段"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(domain) = normalize_domain(raw_domain) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::validation_failed("domain 格式非法或不受支持"),
                );
                r.req_id = req_id;
                return r;
            };
            match provider.request_fill(entity_id, &domain) {
                Ok(fill) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("request_fill".to_string()),
                    locked: Some(false),
                    masking_mode: Some(provider.masking_mode()),
                    items: None,
                    fill: Some(fill),
                    status: None,
                    message: None,
                    autofill: None,
                    req_id: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("request_fill"), err),
            }
        }
        // 显式拒绝一切未知或写入类操作（禁止写库、禁止绕过 staging_proposals、禁止读 Cookies/DPAPI）。
        other => NativeResponse::err(
            Some(other),
            IpcError {
                code: IpcErrorCode::Forbidden,
                message: format!("Native Messaging 拒绝未授权操作: {other}"),
                detail: Some("NATIVE_OP_FORBIDDEN".to_string()),
            },
        ),
    };
    resp.req_id = req_id;
    resp
}

/// 端到端处理一条完整 `u32 LE` Native Messaging 请求帧，返回 `u32 LE` 响应帧。
pub fn handle_native_frame<P: NativeMessagingVaultProvider>(
    provider: &P,
    frame: &[u8],
) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(frame);
    let response = match read_native_frame(&mut cursor) {
        Ok(value) if cursor.position() as usize == frame.len() => {
            handle_native_request_value(provider, &value)
        }
        Ok(_) => NativeResponse::err(
            None,
            IpcError::invalid_argument("Native Messaging 帧存在多余尾部字节"),
        ),
        Err(err) => NativeResponse::err(None, err),
    };
    encode_native_frame(&response).unwrap_or_else(|_| {
        let fallback = NativeResponse::err(None, IpcError::storage("响应帧超出 64 KiB 上限"));
        encode_native_frame(&fallback).expect("fallback frame fits")
    })
}

/// 持续消费浏览器 Native Messaging `stdin`/`stdout` 字节流，直至对端正常 EOF 关闭。
///
/// * 帧边界读到 0 字节（干净 EOF）立即返回 `Ok(processed_frames)`；
/// * 单帧格式错误或超限写回标准错误响应帧后安全退出，防止恶意字节流导致死循环或 OOM。
pub fn run_stdio_host_loop<R: Read, W: Write, P: NativeMessagingVaultProvider>(
    reader: &mut R,
    writer: &mut W,
    provider: &P,
) -> Result<usize, IpcError> {
    let mut processed = 0usize;
    loop {
        let mut first = [0u8; 1];
        match reader.read(&mut first) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(IpcError::storage(format!(
                    "读取 Native Messaging 帧头失败: {err}"
                )))
            }
        }
        let mut header = [0u8; 4];
        header[0] = first[0];
        if let Err(err) = reader.read_exact(&mut header[1..]) {
            let resp = NativeResponse::err(
                None,
                IpcError::invalid_argument(format!("Native Messaging 帧头截断: {err}")),
            );
            let _ = write_native_frame(writer, &resp);
            return Err(IpcError::invalid_argument(format!(
                "Native Messaging 帧头截断: {err}"
            )));
        }

        let declared = u32::from_le_bytes(header) as usize;
        if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
            let err = IpcError::validation_failed(format!(
                "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
            ));
            let resp = NativeResponse::err(None, err.clone());
            let _ = write_native_frame(writer, &resp);
            return Err(err);
        }

        let mut buf = vec![0u8; 4 + declared];
        buf[..4].copy_from_slice(&header);
        if let Err(err) = reader.read_exact(&mut buf[4..]) {
            let ipc_err = IpcError::invalid_argument(format!("Native Messaging 帧体截断: {err}"));
            let resp = NativeResponse::err(None, ipc_err.clone());
            let _ = write_native_frame(writer, &resp);
            return Err(ipc_err);
        }

        let response_frame = handle_native_frame(provider, &buf);
        writer
            .write_all(&response_frame)
            .map_err(|e| IpcError::storage(format!("写入 Native Messaging 帧失败: {e}")))?;
        writer
            .flush()
            .map_err(|e| IpcError::storage(format!("刷新 Native Messaging 输出流失败: {e}")))?;
        processed = processed.saturating_add(1);
    }
    Ok(processed)
}

/// 绑定真实 `VaultRuntime` 的受锁态与防窥态门控提供方。
pub struct VaultRuntimeNativeProvider<'a> {
    runtime: &'a VaultRuntime,
}

impl<'a> VaultRuntimeNativeProvider<'a> {
    pub fn new(runtime: &'a VaultRuntime) -> Self {
        Self { runtime }
    }
}

impl<'a> NativeMessagingVaultProvider for VaultRuntimeNativeProvider<'a> {
    fn is_unlocked(&self) -> bool {
        !self.runtime.is_locked()
    }

    fn masking_mode(&self) -> NativeMaskingMode {
        current_masking_mode().into()
    }

    fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError> {
        if self.runtime.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝域名匹配查询"));
        }
        let query_host = normalize_domain(domain)
            .ok_or_else(|| IpcError::validation_failed("domain 格式非法"))?;

        self.runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT id, display_name, attributes_json FROM entities \
                     WHERE entity_type IN ('platform_account', 'cloud_account') \
                       AND archived_at IS NULL \
                       AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream') \
                     ORDER BY updated_at DESC, created_at DESC;",
                )
                .map_err(|e| IpcError::storage(format!("查询账号实体失败: {e}")))?;

            let rows = stmt
                .query_map(params![], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| IpcError::storage(format!("遍历账号实体失败: {e}")))?;

            let mut out = Vec::new();
            for row in rows.flatten() {
                let (entity_id, display_name, attrs_json) = row;
                let Ok(attrs) = serde_json::from_str::<EntityAttributes>(&attrs_json) else {
                    continue;
                };
                match attrs {
                    EntityAttributes::PlatformAccount(acct) => {
                        let Some(candidate_host) = acct
                            .login_url
                            .as_deref()
                            .and_then(normalize_domain)
                        else {
                            continue;
                        };
                        if !domains_match(&candidate_host, &query_host) {
                            continue;
                        }
                        out.push(NativeAccountSummary {
                            entity_id,
                            title: display_name,
                            alias_l0: Some(acct.platform_name),
                            username_display: acct.handle,
                            domain: candidate_host,
                            has_totp: acct.totp_secret_ref.is_some(),
                        });
                    }
                    EntityAttributes::CloudAccount(cloud) => {
                        let Some(candidate_host) = normalize_domain(&cloud.console_url) else {
                            continue;
                        };
                        if !domains_match(&candidate_host, &query_host) {
                            continue;
                        }
                        out.push(NativeAccountSummary {
                            entity_id,
                            title: display_name,
                            alias_l0: cloud.account_id.clone(),
                            username_display: cloud.account_id,
                            domain: candidate_host,
                            has_totp: false,
                        });
                    }
                    _ => {}
                }
            }
            Ok(out)
        })
    }

    fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError> {
        if self.runtime.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝凭证填充请求"));
        }
        if self.masking_mode() == NativeMaskingMode::Full {
            return Err(IpcError {
                code: IpcErrorCode::ValidationFailed,
                message: "full 掩码模式下禁止明文操作: native_fill".to_string(),
                detail: Some(
                    "PRIVACY_MASK_BLOCKED; sensitive_action=native_fill; masking_mode=full"
                        .to_string(),
                ),
            });
        }
        let query_host = normalize_domain(domain)
            .ok_or_else(|| IpcError::validation_failed("domain 格式非法"))?;

        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, entity_id)?;
            let (candidate_host, username, secret_ref, totp_ref) = match &detail.entity.attributes {
                EntityAttributes::PlatformAccount(acct) => {
                    let host = acct
                        .login_url
                        .as_deref()
                        .and_then(normalize_domain)
                        .ok_or_else(|| IpcError::validation_failed("目标账号缺少有效登录域名"))?;
                    let secret = acct
                        .password_ref
                        .as_ref()
                        .ok_or_else(|| IpcError::not_found("目标账号未配置可填充密码密料"))?;
                    (host, acct.handle.clone(), secret, acct.totp_secret_ref.as_ref())
                }
                EntityAttributes::CloudAccount(cloud) => {
                    let host = normalize_domain(&cloud.console_url)
                        .ok_or_else(|| IpcError::validation_failed("目标云账号缺少有效控制台域名"))?;
                    let secret = cloud
                        .root_credential_ref
                        .as_ref()
                        .ok_or_else(|| IpcError::not_found("目标云账号未配置主凭据密料"))?;
                    (host, cloud.account_id.clone(), secret, None)
                }
                _ => {
                    return Err(IpcError::validation_failed(
                        "Native Messaging 仅支持账号类实体单次填充",
                    ));
                }
            };

            if !domains_match(&candidate_host, &query_host) {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "目标账号域名与当前标签页域名不匹配，拒绝跨站填充".to_string(),
                    detail: Some("NATIVE_DOMAIN_MISMATCH".to_string()),
                });
            }

            let raw_bytes = Zeroizing::new(
                session
                    .cold
                    .get(&secret_ref.cold_blob_id)
                    .map_err(IpcError::storage)?,
            );
            let password = String::from_utf8(raw_bytes.to_vec())
                .map_err(|_| IpcError::storage("密料冷块不是有效的 UTF-8 文本"))?;

            let totp_code = if let Some(tref) = totp_ref {
                if let Ok(tbytes) = session.cold.get(&tref.cold_blob_id) {
                    let seed = Zeroizing::new(String::from_utf8_lossy(&tbytes).to_string());
                    let unix_secs = (crate::core::storage::envelope::now_millis() / 1000).max(0) as u64;
                    crate::core::totp::derive_totp_sha1_6(seed.as_str(), unix_secs)
                        .ok()
                        .map(|c| c.as_str().to_string())
                } else {
                    None
                }
            } else {
                None
            };

            repo::record_usage_event(
                &session.db,
                &RecordUsageEventRequest {
                    action: Some(UsageAction::PrivateCopy),
                    kind: Some(UsageKind::PrivateCopy),
                    target_entity_id: entity_id.to_string(),
                    target_field: Some("password".to_string()),
                    platform_id: None,
                    group_id: detail.entity.group_ids.first().cloned(),
                    context: UsageContext::Vault,
                    occurred_at: None,
                    session_id: None,
                    detail: Some(format!("native_messaging:request_fill domain={query_host}")),
                },
            )?;

            Ok(NativeFillPayload {
                entity_id: entity_id.to_string(),
                domain: candidate_host,
                username,
                password,
                totp_code,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use serde_json::json;

    use super::*;

    struct MockNativeProvider {
        unlocked: AtomicBool,
        masking: NativeMaskingMode,
        fill_audits: AtomicU32,
    }

    impl MockNativeProvider {
        fn new(unlocked: bool, masking: NativeMaskingMode) -> Self {
            Self {
                unlocked: AtomicBool::new(unlocked),
                masking,
                fill_audits: AtomicU32::new(0),
            }
        }
    }

    impl NativeMessagingVaultProvider for MockNativeProvider {
        fn is_unlocked(&self) -> bool {
            self.unlocked.load(Ordering::SeqCst)
        }

        fn masking_mode(&self) -> NativeMaskingMode {
            self.masking
        }

        fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError> {
            if !self.is_unlocked() {
                return Err(IpcError::crypto_locked("locked"));
            }
            if domains_match("login.example.com", domain) {
                Ok(vec![NativeAccountSummary {
                    entity_id: "ent_acct_1".to_string(),
                    title: "Example Prod".to_string(),
                    alias_l0: Some("Example Cloud".to_string()),
                    username_display: Some("ops@example.com".to_string()),
                    domain: "login.example.com".to_string(),
                    has_totp: false,
                }])
            } else {
                Ok(Vec::new())
            }
        }

        fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError> {
            if !self.is_unlocked() {
                return Err(IpcError::crypto_locked("locked"));
            }
            if entity_id != "ent_acct_1" {
                return Err(IpcError::not_found("not found"));
            }
            if !domains_match("login.example.com", domain) {
                return Err(IpcError::new(IpcErrorCode::Forbidden, "domain mismatch"));
            }
            self.fill_audits.fetch_add(1, Ordering::SeqCst);
            Ok(NativeFillPayload {
                entity_id: entity_id.to_string(),
                domain: "login.example.com".to_string(),
                username: Some("ops@example.com".to_string()),
                password: "s3cr3t-oneshot-fill!".to_string(),
                totp_code: None,
            })
        }
    }

    #[test]
    fn u32_le_frame_codec_and_oversized_or_malformed_rejected() {
        let payload = json!({ "op": "ping", "version": 1 });
        let frame = encode_native_frame(&payload).expect("encode valid frame");
        let expected_len = (frame.len() - 4) as u32;
        assert_eq!(&frame[..4], &expected_len.to_le_bytes());

        let decoded = decode_native_frame(&frame).expect("decode valid frame");
        assert_eq!(decoded, payload);

        let mut cursor = Cursor::new(frame.clone());
        let streamed = read_native_frame(&mut cursor).expect("stream read valid frame");
        assert_eq!(streamed, payload);

        // 超过 64 KiB（65,536 B）硬上限必须拒收
        let oversized = json!({ "op": "ping", "pad": "a".repeat(MAX_NATIVE_FRAME_BYTES) });
        let err = encode_native_frame(&oversized).expect_err("oversized encode must fail");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        let mut bad_header = Vec::from(((MAX_NATIVE_FRAME_BYTES + 1) as u32).to_le_bytes());
        bad_header.extend_from_slice(b"{}");
        let err_decode = decode_native_frame(&bad_header).expect_err("oversized decode must fail");
        assert_eq!(err_decode.code, IpcErrorCode::ValidationFailed);

        let mut bad_stream = Cursor::new(bad_header);
        let err_stream = read_native_frame(&mut bad_stream).expect_err("oversized stream must fail");
        assert_eq!(err_stream.code, IpcErrorCode::ValidationFailed);

        // 截断帧与零长度帧必须拒收
        let zero_len = vec![0, 0, 0, 0, b'{'];
        assert!(decode_native_frame(&zero_len).is_err());
        assert!(decode_native_frame(&frame[..frame.len() - 1]).is_err());
    }

    #[test]
    fn locked_vault_blocks_query_and_fill_but_allows_ping() {
        let provider = MockNativeProvider::new(false, NativeMaskingMode::Balanced);

        let ping_req = encode_native_frame(&json!({ "op": "ping", "version": 1 })).unwrap();
        let ping_resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &ping_req)).unwrap())
                .unwrap();
        assert!(ping_resp.ok);
        assert_eq!(ping_resp.locked, Some(true));

        let query_req = encode_native_frame(&json!({
            "op": "query_domain",
            "version": 1,
            "domain": "sub.example.com"
        }))
        .unwrap();
        let query_resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &query_req)).unwrap())
                .unwrap();
        assert!(!query_resp.ok);
        assert_eq!(query_resp.error.unwrap().code, IpcErrorCode::CryptoLocked);

        let fill_req = encode_native_frame(&json!({
            "op": "request_fill",
            "version": 1,
            "entity_id": "ent_acct_1",
            "domain": "login.example.com"
        }))
        .unwrap();
        let fill_resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &fill_req)).unwrap())
                .unwrap();
        assert!(!fill_resp.ok);
        assert_eq!(fill_resp.error.unwrap().code, IpcErrorCode::CryptoLocked);
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn full_masking_mode_blocks_request_fill_with_validation_failed_and_privacy_mask_blocked() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Full);

        let fill_req = encode_native_frame(&json!({
            "op": "request_fill",
            "version": 1,
            "entity_id": "ent_acct_1",
            "domain": "login.example.com"
        }))
        .unwrap();
        let resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &fill_req)).unwrap())
                .unwrap();
        assert!(!resp.ok);
        let err = resp.error.expect("error payload");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or("")
                .contains("PRIVACY_MASK_BLOCKED"),
            "expected PRIVACY_MASK_BLOCKED detail, got {:?}",
            err.detail
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unlocked_query_domain_returns_summaries_without_secrets_and_request_fill_returns_oneshot() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);

        let query_req = encode_native_frame(&json!({
            "op": "query_domain",
            "version": 1,
            "domain": "https://user:pass@app.example.com/login?next=1"
        }))
        .unwrap();
        let query_frame = handle_native_frame(&provider, &query_req);
        let query_val = decode_native_frame(&query_frame).unwrap();
        let query_str = query_val.to_string();
        assert!(!query_str.contains("s3cr3t-oneshot-fill!"));
        assert!(!query_str.contains("password"));
        assert!(!query_str.contains("totp"));
        assert!(!query_str.contains("cvv"));

        let query_resp: NativeResponse = serde_json::from_value(query_val).unwrap();
        assert!(query_resp.ok);
        let items = query_resp.items.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].entity_id, "ent_acct_1");
        assert_eq!(items[0].username_display.as_deref(), Some("ops@example.com"));

        let fill_req = encode_native_frame(&json!({
            "op": "request_fill",
            "version": 1,
            "entity_id": "ent_acct_1",
            "domain": "app.example.com"
        }))
        .unwrap();
        let fill_resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &fill_req)).unwrap())
                .unwrap();
        assert!(fill_resp.ok);
        let fill = fill_resp.fill.unwrap();
        assert_eq!(fill.entity_id, "ent_acct_1");
        assert_eq!(fill.password.as_str(), "s3cr3t-oneshot-fill!");
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 1);
        // Debug 输出不得泄露密码明文
        assert!(!format!("{fill:?}").contains("s3cr3t-oneshot-fill!"));
    }

    #[test]
    fn unknown_and_write_ops_are_rejected_with_forbidden() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        for op in [
            "write_vault",
            "create_entity",
            "delete_entity",
            "read_cookies",
            "dpapi_decrypt",
        ] {
            let req = encode_native_frame(&json!({ "op": op, "version": 1 })).unwrap();
            let resp: NativeResponse =
                serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &req)).unwrap())
                    .unwrap();
            assert!(!resp.ok, "op {op} must be rejected");
            assert_eq!(resp.error.unwrap().code, IpcErrorCode::Forbidden);
        }
    }

    #[test]
    fn vault_runtime_query_domain_excludes_archived_and_deleted_upstream() {
        use crate::core::entities::{
            PlatformAccountAttributes, PlatformAccountStatus, ServiceType,
        };
        use crate::core::storage::keys::VaultKeys;
        use crate::ipc::UpsertEntityRequest;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_native_lifecycle_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let active_id = runtime
            .with_session(|session| {
                let make_acct = |name: &str| -> String {
                    let ent = repo::upsert_entity_with_pwd_hmac(
                        &session.db,
                        &session.cold,
                        &UpsertEntityRequest {
                            id: None,
                            display_name: name.to_string(),
                            region_code: None,
                            group_ids: Vec::new(),
                            status: None,
                            tags: Vec::new(),
                            attributes: EntityAttributes::PlatformAccount(
                                PlatformAccountAttributes {
                                    platform_name: name.to_string(),
                                    service_type: ServiceType::SocialCustom,
                                    login_url: Some("https://login.example.com".to_string()),
                                    login_method: None,
                                    primary_email_id: None,
                                    handle: Some(format!("{name}@example.com")),
                                    password_ref: None,
                                    password_hint: None,
                                    totp_secret_ref: None,
                                    backup_codes_ref: None,
                                    security_questions: Vec::new(),
                                    registration_identity_id: None,
                                    registration_address_snapshot: None,
                                    registration_postal_code: None,
                                    registration_ip_snapshot_id: None,
                                    registered_at: None,
                                    container_id: None,
                                    status: Some(PlatformAccountStatus::Active),
                                    subscription: None,
                                    session_state_ref: None,
                                    cookie_ttl_summary: None,
                                    notes: None,
                                },
                            ),
                            change_source: None,
                            note: None,
                        },
                        &session.pwd_hmac,
                    )
                    .unwrap();
                    ent.id
                };

                let active = make_acct("ActiveAcct");
                let archived = make_acct("ArchivedAcct");
                let deleted = make_acct("DeletedUpstreamAcct");

                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'archived' WHERE id = ?1;",
                        params![archived],
                    )
                    .unwrap();
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'deleted_upstream' WHERE id = ?1;",
                        params![deleted],
                    )
                    .unwrap();
                Ok(active)
            })
            .unwrap();

        let provider = VaultRuntimeNativeProvider::new(&runtime);
        let hits = provider.query_domain("app.example.com").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, active_id);

        // stdio 宿主循环：空 EOF 正常返回 0
        let mut empty_in = std::io::Cursor::new(Vec::<u8>::new());
        let mut empty_out = Vec::<u8>::new();
        let zero = run_stdio_host_loop(&mut empty_in, &mut empty_out, &provider).unwrap();
        assert_eq!(zero, 0);
        assert!(empty_out.is_empty());

        // stdio 宿主循环：解锁态多帧顺序往返（ping + query_domain）
        let mut multi_in = Vec::new();
        multi_in.extend_from_slice(&encode_native_frame(&serde_json::json!({ "op": "ping" })).unwrap());
        multi_in.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "query_domain", "domain": "app.example.com" }))
                .unwrap(),
        );
        let mut cursor_in = std::io::Cursor::new(multi_in);
        let mut out_bytes = Vec::new();
        let count = run_stdio_host_loop(&mut cursor_in, &mut out_bytes, &provider).unwrap();
        assert_eq!(count, 2);

        let mut resp_cursor = std::io::Cursor::new(out_bytes);
        let r1 = read_native_frame(&mut resp_cursor).unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["locked"], false);
        let r2 = read_native_frame(&mut resp_cursor).unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["items"].as_array().unwrap().len(), 1);

        // 锁态下 stdio 宿主循环：ping 报 locked，query_domain 返回 CRYPTO_LOCKED
        runtime.lock();
        let mut locked_in = Vec::new();
        locked_in.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "query_domain", "domain": "app.example.com" }))
                .unwrap(),
        );
        let mut locked_cursor = std::io::Cursor::new(locked_in);
        let mut locked_out = Vec::new();
        let locked_count =
            run_stdio_host_loop(&mut locked_cursor, &mut locked_out, &provider).unwrap();
        assert_eq!(locked_count, 1);
        let locked_resp = read_native_frame(&mut std::io::Cursor::new(locked_out)).unwrap();
        assert_eq!(locked_resp["ok"], false);
        assert_eq!(locked_resp["error"]["code"], "crypto_locked");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn etld1_shared_hosting_tenant_boundaries_and_legacy_suffixes() {
        // 共享托管后缀必须作为租户边界：alice.suffix 与 bob.suffix 不同站，子域归属租户。
        for suffix in [
            "github.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
            "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net",
        ] {
            let alice = format!("alice.{suffix}");
            let bob = format!("bob.{suffix}");
            let login = format!("login.{alice}");
            assert_eq!(extract_etld1(&alice), alice, "{suffix}");
            assert_eq!(extract_etld1(&login), alice, "{suffix}");
            assert!(domains_match(&alice, &login), "{suffix}");
            assert!(!domains_match(&alice, &bob), "{suffix}");
        }
        // S3 虚拟主机端点：租户键为完整主机；不同 bucket/region/alias/带点桶都不同站。
        for ep in [
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "s3.us-east-1.amazonaws.com.cn",
            "s3.dualstack.us-east-1.amazonaws.com",
            "s3.dualstack.us-east-1.amazonaws.com.cn",
            "s3-us-west-2.amazonaws.com",
            "s3.website.amazonaws.com",
            "s3.website-us-east-1.amazonaws.com",
            "s3.website.us-east-1.amazonaws.com",
            "s3-website.us-east-1.amazonaws.com",
            "s3-website-us-east-1.amazonaws.com",
            "s3-accelerate.amazonaws.com",
        ] {
            let alice = format!("alice.{ep}");
            let evil = format!("evil.{ep}");
            assert_eq!(extract_etld1(&alice), alice, "{ep}");
            assert_eq!(extract_etld1(&evil), evil, "{ep}");
            assert!(!domains_match(&alice, &evil), "{ep}");
            let dotted = format!("x.{alice}");
            assert_eq!(extract_etld1(&dotted), dotted, "{ep}");
            assert!(!domains_match(&alice, &dotted), "{ep}");
        }
        for (a, b) in [
            ("alice.s3.amazonaws.com", "evil.s3.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3.eu-west-1.amazonaws.com"),
            ("alice.s3.amazonaws.com", "alice.s3.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3.dualstack.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3-website-us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com.cn", "alice.s3.cn-north-1.amazonaws.com.cn"),
            ("alice.s3.us-east-1.amazonaws.com.cn", "evil.s3.us-east-1.amazonaws.com.cn"),
            ("alice.s3.eu-west-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "evil.bucket.s3.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "my.bucket.s3.us-east-1.amazonaws.com"),
            ("my.bucket.s3.us-east-1.amazonaws.com", "my.bucket.s3.eu-west-1.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "sub.my.bucket.s3.amazonaws.com"),
            ("bucket-a.s3.amazonaws.com", "sub.bucket-a.s3.amazonaws.com"),
            ("alice.s3-website.eu-west-1.amazonaws.com", "evil.s3-website.eu-west-1.amazonaws.com"),
            ("alice.s3.website.amazonaws.com", "evil.s3.website.amazonaws.com"),
            ("alice.s3.website-us-east-1.amazonaws.com", "evil.s3.website-us-east-1.amazonaws.com"),
        ] {
            assert!(!domains_match(a, b), "{a} vs {b}");
        }
        for h in [
            "my.bucket.s3.amazonaws.com",
            "my.bucket.s3.us-east-1.amazonaws.com",
            "sub.my.bucket.s3.amazonaws.com",
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "s3.amazonaws.com.cn",
            "s3.us-east-1.amazonaws.com.cn",
        ] {
            assert_eq!(extract_etld1(h), h);
        }
        assert!(domains_match("alice.s3.us-east-1.amazonaws.com", "alice.s3.us-east-1.amazonaws.com"));
        assert!(domains_match("my.bucket.s3.us-east-1.amazonaws.com", "my.bucket.s3.us-east-1.amazonaws.com"));
        assert!(!domains_match("bucket-a.s3.amazonaws.com.evil.com", "bucket-a.s3.amazonaws.com"));
        // 既有 co.uk 等双段后缀规则与普通域名不回归。
        assert_eq!(extract_etld1("portal.service.co.uk"), "service.co.uk");
        assert_eq!(extract_etld1("service.co.uk"), "service.co.uk");
        assert!(domains_match("portal.service.co.uk", "service.co.uk"));
        assert!(!domains_match("portal.other.co.uk", "portal.service.co.uk"));
        assert_eq!(extract_etld1("login.example.com"), "example.com");
        assert!(domains_match("login.example.com", "example.com"));
        assert!(!domains_match("example.com.evil.com", "example.com"));
    }
}
