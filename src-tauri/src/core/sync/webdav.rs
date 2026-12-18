//! Wave R3-2 · 受控 WebDAV 加密分片传输通道（同步 `TcpStream` + `native-tls`）。
//!
//! 安全边界：
//! * 唯一出网口 `connect_webdav_stream` 严格挂牌 `sync_webdav_https_connect` 白名单；
//! * 生产态强制仅允许 `https://`（仅 `#[cfg(test)]` 允许 `http://127.0.0.1:<port>` 本地环回测试）；
//! * 仅实现最小 `MKCOL`、`PROPFIND`（`Depth: 1`）、`GET`、`PUT` 子集，严禁跟随 3xx 重定向；
//! * 严格路径白名单：仅允许 `peers/<device_id>.(peer.)json`、`deltas/<device_id>_<seq:08>.avdelta`、
//!   `blobs/<64hex>.avblob`，拒绝路径穿越（`..`）与任意非白名单文件；
//! * 硬超时 + 响应体增量上限（复用 `MAX_PEER_BYTES`/`MAX_DELTA_BYTES`/`MAX_BLOB_BYTES`）；
//! * `WebDavCredentials` 派生 `Zeroize + ZeroizeOnDrop` 且 `Debug` 全脱敏。

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use native_tls::{TlsConnector, TlsStream};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::crypto;
use crate::core::storage::envelope::base64_encode;
use crate::ipc::IpcError;

use super::{
    is_lower_hex_64, parse_blob_file_name, parse_delta_file_name, validate_device_id,
    validate_flat_file_name, MAX_BLOB_BYTES, MAX_DELTA_BYTES, MAX_PEER_BYTES,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROPFIND_BYTES: u64 = 4 * 1024 * 1024;
const PROPFIND_BODY: &[u8] =
    b"<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>";

/// WebDAV Basic 认证凭据（内存自动清零，Debug 脱敏）。
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WebDavCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for WebDavCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// 经过严格校验的 WebDAV 端点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    /// 规范化前缀路径：根路径为 `""`，子路径形如 `"/dav/anchor"`（不以 `/` 结尾）。
    pub base_path: String,
}

impl WebDavEndpoint {
    fn host_header(&self) -> String {
        let default_port = if self.use_tls { 443 } else { 80 };
        if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn full_path(&self, suffix: &str) -> String {
        let trimmed = suffix.trim_start_matches('/');
        if trimmed.is_empty() {
            if self.base_path.is_empty() {
                "/".to_string()
            } else {
                format!("{}/", self.base_path)
            }
        } else if self.base_path.is_empty() {
            format!("/{trimmed}")
        } else {
            format!("{}/{trimmed}", self.base_path)
        }
    }
}

/// 校验并解析 WebDAV 端点 URL。
/// 生产态强制 `https://`；单测模式下额外允许 `http://127.0.0.1:<port>` 环回 mock 服务器。
pub fn parse_webdav_endpoint(raw: &str) -> Result<WebDavEndpoint, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(IpcError::invalid_argument("WebDAV 端点 URL 长度非法"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(IpcError::invalid_argument(
            "WebDAV 端点 URL 不得包含空白或控制字符",
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(IpcError::invalid_argument(
            "WebDAV 端点 URL 不得包含查询参数或 fragment",
        ));
    }

    let (use_tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        #[cfg(not(test))]
        {
            let _ = rest;
            return Err(IpcError::invalid_argument(
                "WebDAV 生产环境仅允许 https:// 协议，禁止明文 http://",
            ));
        }
        #[cfg(test)]
        {
            (false, rest)
        }
    } else {
        return Err(IpcError::invalid_argument(
            "WebDAV 端点必须以 https:// 开头",
        ));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(IpcError::invalid_argument(
            "WebDAV 端点主机非法或包含内联凭据",
        ));
    }
    if authority.starts_with('[') {
        return Err(IpcError::invalid_argument(
            "WebDAV 端点暂不支持字面量 IPv6 主机",
        ));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let parsed_port = p
                .parse::<u16>()
                .map_err(|_| IpcError::invalid_argument("WebDAV 端点端口非法"))?;
            if parsed_port == 0 {
                return Err(IpcError::invalid_argument("WebDAV 端点端口不得为 0"));
            }
            (h.to_ascii_lowercase(), parsed_port)
        }
        None => (authority.to_ascii_lowercase(), if use_tls { 443 } else { 80 }),
    };

    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(IpcError::invalid_argument("WebDAV 端点主机名非法"));
    }
    if !use_tls && host != "127.0.0.1" {
        return Err(IpcError::invalid_argument(
            "WebDAV 明文 http:// 仅允许单测 127.0.0.1 环回地址",
        ));
    }

    let mut clean_segments = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\\') || seg.contains('\0') {
            return Err(IpcError::invalid_argument(
                "WebDAV 端点路径严禁包含 `.`、`..` 或反斜杠",
            ));
        }
        clean_segments.push(seg);
    }
    let base_path = if clean_segments.is_empty() {
        String::new()
    } else {
        format!("/{}", clean_segments.join("/"))
    };

    Ok(WebDavEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

/// 校验 WebDAV 远端相对路径白名单（仅允许 `peers/`、`deltas/`、`blobs/` 下合法密文/公告文件名）。
pub fn validate_remote_rel_path(rel_path: &str) -> Result<(&str, &str), IpcError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains("..")
        || rel_path.contains('?')
        || rel_path.contains('#')
        || rel_path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(IpcError::invalid_argument(format!(
            "WebDAV 远端路径非法: {rel_path}"
        )));
    }
    let (subdir, file_name) = rel_path.split_once('/').ok_or_else(|| {
        IpcError::invalid_argument(format!("WebDAV 远端路径缺少白名单子目录: {rel_path}"))
    })?;
    if file_name.contains('/') {
        return Err(IpcError::invalid_argument(format!(
            "WebDAV 远端路径禁止多级嵌套: {rel_path}"
        )));
    }
    validate_flat_file_name(file_name)?;
    match subdir {
        "peers" => {
            let device_id = file_name
                .strip_suffix(".peer.json")
                .or_else(|| file_name.strip_suffix(".json"))
                .ok_or_else(|| {
                    IpcError::invalid_argument(format!(
                        "WebDAV peers/ 仅允许 .peer.json 或 .json 公告: {file_name}"
                    ))
                })?;
            validate_device_id(device_id)?;
        }
        "deltas" => {
            parse_delta_file_name(file_name)?;
        }
        "blobs" => {
            parse_blob_file_name(file_name)?;
        }
        _ => {
            return Err(IpcError::invalid_argument(format!(
                "WebDAV 仅允许 peers/deltas/blobs 子目录，已拒绝: {rel_path}"
            )));
        }
    }
    Ok((subdir, file_name))
}

fn max_bytes_for_subdir(subdir: &str) -> Result<u64, IpcError> {
    match subdir {
        "peers" => Ok(MAX_PEER_BYTES),
        "deltas" => Ok(MAX_DELTA_BYTES),
        "blobs" => Ok(MAX_BLOB_BYTES),
        _ => Err(IpcError::invalid_argument("未知 WebDAV 子目录")),
    }
}

enum WebDavStream {
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(test)]
    PlainLoopback(TcpStream),
}

impl Read for WebDavStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            WebDavStream::Tls(s) => s.read(buf),
            #[cfg(test)]
            WebDavStream::PlainLoopback(s) => s.read(buf),
        }
    }
}

impl Write for WebDavStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            WebDavStream::Tls(s) => s.write(buf),
            #[cfg(test)]
            WebDavStream::PlainLoopback(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            WebDavStream::Tls(s) => s.flush(),
            #[cfg(test)]
            WebDavStream::PlainLoopback(s) => s.flush(),
        }
    }
}

/// 唯一 WebDAV 出网连接出口（同步 `TcpStream` + `native-tls`，零异步运行库）。
fn connect_webdav_stream(
    endpoint: &WebDavEndpoint,
    tls_pinned_sha256: Option<&str>,
) -> Result<WebDavStream, IpcError> {
    let addrs: Vec<_> = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|err| IpcError::storage(format!("WebDAV 域名解析失败: {err}")))?
        .collect();
    if addrs.is_empty() {
        return Err(IpcError::storage("WebDAV 域名未解析到任何地址"));
    }

    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        // # ALLOW_V4_NET: sync_webdav_https_connect
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let tcp = connected.ok_or_else(|| {
        IpcError::storage(format!(
            "WebDAV TCP 连接失败: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    })?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|err| IpcError::storage(format!("设置 WebDAV 读超时失败: {err}")))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|err| IpcError::storage(format!("设置 WebDAV 写超时失败: {err}")))?;

    if !endpoint.use_tls {
        #[cfg(test)]
        {
            if endpoint.host == "127.0.0.1" {
                return Ok(WebDavStream::PlainLoopback(tcp));
            }
        }
        return Err(IpcError::invalid_argument("WebDAV 必须使用 TLS"));
    }

    let connector = TlsConnector::new()
        .map_err(|err| IpcError::storage(format!("初始化 WebDAV TLS 失败: {err}")))?;
    let tls_stream = connector
        .connect(&endpoint.host, tcp)
        .map_err(|err| IpcError::storage(format!("WebDAV TLS 握手失败: {err}")))?;

    if let Some(expected_pin) = tls_pinned_sha256 {
        let cert = tls_stream
            .peer_certificate()
            .map_err(|err| IpcError::storage(format!("读取 WebDAV 对端证书失败: {err}")))?
            .ok_or_else(|| IpcError::validation_failed("WebDAV 对端未提供 TLS 证书"))?;
        let der = cert
            .to_der()
            .map_err(|err| IpcError::storage(format!("导出 WebDAV 证书 DER 失败: {err}")))?;
        let actual_pin = crypto::hex_encode(&Sha256::digest(&der));
        if !actual_pin.eq_ignore_ascii_case(expected_pin) {
            return Err(IpcError::validation_failed(
                "WebDAV TLS 证书 SHA-256 指纹与钉扎值不匹配，已阻断连接",
            ));
        }
    }

    Ok(WebDavStream::Tls(Box::new(tls_stream)))
}

struct HttpResponse {
    status_code: u16,
    body: Vec<u8>,
}

/// 最小同步 WebDAV 客户端。
pub struct WebDavClient {
    endpoint: WebDavEndpoint,
    credentials: Option<WebDavCredentials>,
    tls_pinned_sha256: Option<String>,
}

impl WebDavClient {
    pub fn new(
        endpoint_url: &str,
        credentials: Option<WebDavCredentials>,
        tls_pinned_sha256: Option<String>,
    ) -> Result<Self, IpcError> {
        let endpoint = parse_webdav_endpoint(endpoint_url)?;
        let normalized_pin = match tls_pinned_sha256 {
            Some(raw) => {
                let pin = raw.trim().to_ascii_lowercase();
                if pin.is_empty() {
                    None
                } else if !is_lower_hex_64(&pin) {
                    return Err(IpcError::invalid_argument(
                        "webdav_tls_pinned_sha256 必须为 64 位小写 hex",
                    ));
                } else {
                    Some(pin)
                }
            }
            None => None,
        };
        Ok(Self {
            endpoint,
            credentials,
            tls_pinned_sha256: normalized_pin,
        })
    }

    fn auth_header_value(&self) -> Option<Zeroizing<String>> {
        let creds = self.credentials.as_ref()?;
        let combined = Zeroizing::new(format!("{}:{}", creds.username, creds.password));
        let encoded = Zeroizing::new(base64_encode(combined.as_bytes()));
        Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
    }

    fn execute(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        max_response_bytes: u64,
    ) -> Result<HttpResponse, IpcError> {
        let mut stream =
            connect_webdav_stream(&self.endpoint, self.tls_pinned_sha256.as_deref())?;

        let mut req = Zeroizing::new(String::with_capacity(256));
        req.push_str(&format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: AnchorVault-WebDAV/1.0\r\nConnection: close\r\n",
            self.endpoint.host_header()
        ));
        if let Some(auth) = self.auth_header_value() {
            req.push_str("Authorization: ");
            req.push_str(&auth);
            req.push_str("\r\n");
        }
        for (k, v) in extra_headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        if !body.is_empty() || matches!(method, "PUT" | "PROPFIND") {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|err| IpcError::storage(format!("发送 WebDAV 请求头失败: {err}")))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .map_err(|err| IpcError::storage(format!("发送 WebDAV 请求体失败: {err}")))?;
        }
        stream
            .flush()
            .map_err(|err| IpcError::storage(format!("刷新 WebDAV 请求失败: {err}")))?;

        read_http_response(&mut stream, max_response_bytes)
    }

    /// 确保远端 `peers` / `deltas` / `blobs` 集合存在（MKCOL，幂等接受 200/201/204/405）。
    pub fn ensure_collections(&self) -> Result<(), IpcError> {
        if !self.endpoint.base_path.is_empty() {
            let root_path = self.endpoint.full_path("");
            let resp = self.execute("MKCOL", &root_path, &[], &[], 64 * 1024)?;
            if !matches!(resp.status_code, 200 | 201 | 204 | 405) {
                return Err(IpcError::storage(format!(
                    "WebDAV MKCOL 根目录失败: HTTP {}",
                    resp.status_code
                )));
            }
        }
        for dir in super::SYNC_DIRS {
            let path = self.endpoint.full_path(&format!("{dir}/"));
            let resp = self.execute("MKCOL", &path, &[], &[], 64 * 1024)?;
            if !matches!(resp.status_code, 200 | 201 | 204 | 405) {
                return Err(IpcError::storage(format!(
                    "WebDAV MKCOL {dir}/ 失败: HTTP {}",
                    resp.status_code
                )));
            }
        }
        Ok(())
    }

    /// 通过 `PROPFIND`（`Depth: 1`）枚举白名单子目录内的合法文件名。
    pub fn list_collection(&self, subdir: &str) -> Result<Vec<String>, IpcError> {
        if !super::SYNC_DIRS.contains(&subdir) {
            return Err(IpcError::invalid_argument("未知 WebDAV 同步子目录"));
        }
        let path = self.endpoint.full_path(&format!("{subdir}/"));
        let resp = self.execute(
            "PROPFIND",
            &path,
            &[
                ("Depth", "1"),
                ("Content-Type", "application/xml; charset=utf-8"),
            ],
            PROPFIND_BODY,
            MAX_PROPFIND_BYTES,
        )?;
        if resp.status_code == 404 {
            return Ok(Vec::new());
        }
        if !matches!(resp.status_code, 200 | 207) {
            return Err(IpcError::storage(format!(
                "WebDAV PROPFIND {subdir}/ 失败: HTTP {}",
                resp.status_code
            )));
        }
        let xml = String::from_utf8(resp.body)
            .map_err(|_| IpcError::validation_failed("WebDAV PROPFIND 响应非合法 UTF-8"))?;
        Ok(extract_whitelisted_names_from_propfind(&xml, subdir))
    }

    /// 拉取单个白名单密文/公告文件；远端 404 返回 `Ok(None)`。
    pub fn get_file(&self, rel_path: &str) -> Result<Option<Vec<u8>>, IpcError> {
        let (subdir, _) = validate_remote_rel_path(rel_path)?;
        let max_bytes = max_bytes_for_subdir(subdir)?;
        let path = self.endpoint.full_path(rel_path);
        let resp = self.execute("GET", &path, &[], &[], max_bytes)?;
        match resp.status_code {
            200 => Ok(Some(resp.body)),
            404 => Ok(None),
            code => Err(IpcError::storage(format!(
                "WebDAV GET {rel_path} 失败: HTTP {code}"
            ))),
        }
    }

    /// 上传单个白名单密文/公告文件。
    pub fn put_file(&self, rel_path: &str, bytes: &[u8]) -> Result<(), IpcError> {
        let (subdir, _) = validate_remote_rel_path(rel_path)?;
        let max_bytes = max_bytes_for_subdir(subdir)?;
        if bytes.len() as u64 > max_bytes {
            return Err(IpcError::validation_failed(format!(
                "WebDAV PUT {rel_path} 体积超限: {} > {max_bytes}",
                bytes.len()
            )));
        }
        let path = self.endpoint.full_path(rel_path);
        let resp = self.execute(
            "PUT",
            &path,
            &[("Content-Type", "application/octet-stream")],
            bytes,
            64 * 1024,
        )?;
        if !matches!(resp.status_code, 200 | 201 | 204) {
            return Err(IpcError::storage(format!(
                "WebDAV PUT {rel_path} 失败: HTTP {}",
                resp.status_code
            )));
        }
        Ok(())
    }
}

fn read_http_response<R: Read>(
    stream: &mut R,
    max_body_bytes: u64,
) -> Result<HttpResponse, IpcError> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    let header_end;
    loop {
        let n = stream
            .read(&mut byte)
            .map_err(|err| IpcError::storage(format!("读取 WebDAV 响应头失败: {err}")))?;
        if n == 0 {
            return Err(IpcError::storage("WebDAV 连接在响应头结束前关闭"));
        }
        header_buf.push(byte[0]);
        if header_buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(IpcError::validation_failed("WebDAV 响应头超过 16 KiB 上限"));
        }
        if header_buf.len() >= 4 && &header_buf[header_buf.len() - 4..] == b"\r\n\r\n" {
            header_end = header_buf.len() - 4;
            break;
        }
    }

    let header_text = std::str::from_utf8(&header_buf[..header_end])
        .map_err(|_| IpcError::validation_failed("WebDAV 响应头非合法 UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| IpcError::validation_failed("WebDAV 响应缺少状态行"))?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(IpcError::validation_failed(format!(
            "不支持的 WebDAV HTTP 版本: {proto}"
        )));
    }
    let status_code = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| IpcError::validation_failed("WebDAV 响应状态码非法"))?;

    // 严禁跟随 3xx 重定向，防止降级为 HTTP 或跨主机泄露 Authorization 头。
    if (300..=399).contains(&status_code) {
        return Err(IpcError::validation_failed(format!(
            "WebDAV 禁止重定向跟随（HTTP {status_code}），请填写最终 HTTPS 端点"
        )));
    }

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim();
            if lower == "content-length" {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| IpcError::validation_failed("WebDAV Content-Length 非法"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(IpcError::validation_failed("WebDAV 存在冲突 Content-Length"));
                    }
                }
                content_length = Some(parsed);
            } else if lower == "transfer-encoding"
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(IpcError::validation_failed(
            "WebDAV 响应同时包含 Transfer-Encoding 与 Content-Length，已拒绝",
        ));
    }

    if matches!(status_code, 204 | 304) {
        return Ok(HttpResponse {
            status_code,
            body: Vec::new(),
        });
    }

    let body = if is_chunked {
        read_chunked_body(stream, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(IpcError::validation_failed(format!(
                "WebDAV 响应体超过上限: {len} > {max_body_bytes}"
            )));
        }
        let mut buf = Vec::with_capacity((len as usize).min(64 * 1024));
        let mut limited = stream.take(len);
        limited
            .read_to_end(&mut buf)
            .map_err(|err| IpcError::storage(format!("读取 WebDAV 响应体失败: {err}")))?;
        if buf.len() as u64 != len {
            return Err(IpcError::storage(format!(
                "读取 WebDAV 响应体截断: 期望 {len} 字节，实际 {} 字节",
                buf.len()
            )));
        }
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = stream.take(max_body_bytes.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|err| IpcError::storage(format!("读取 WebDAV 响应体失败: {err}")))?;
        if buf.len() as u64 > max_body_bytes {
            return Err(IpcError::validation_failed(format!(
                "WebDAV 响应体超过上限: > {max_body_bytes}"
            )));
        }
        buf
    };

    Ok(HttpResponse { status_code, body })
}

fn read_line_crlf<R: Read>(stream: &mut R, max_len: usize) -> Result<String, IpcError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .map_err(|err| IpcError::storage(format!("读取 chunked 行失败: {err}")))?;
        if n == 0 {
            return Err(IpcError::storage("WebDAV chunked 响应提前截断"));
        }
        line.push(byte[0]);
        if line.len() > max_len {
            return Err(IpcError::validation_failed("WebDAV chunked 长度行过长"));
        }
        if line.len() >= 2 && &line[line.len() - 2..] == b"\r\n" {
            line.truncate(line.len() - 2);
            break;
        }
    }
    String::from_utf8(line)
        .map_err(|_| IpcError::validation_failed("WebDAV chunked 长度行非 UTF-8"))
}

fn read_chunked_body<R: Read>(stream: &mut R, max_body_bytes: u64) -> Result<Vec<u8>, IpcError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_crlf(stream, 128)?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| IpcError::validation_failed("WebDAV chunk 长度非法"))?;
        if chunk_len == 0 {
            let mut crlf = [0u8; 2];
            let _ = stream.read(&mut crlf);
            break;
        }
        if (out.len() as u64).saturating_add(chunk_len as u64) > max_body_bytes {
            return Err(IpcError::validation_failed(format!(
                "WebDAV chunked 响应体超过上限: {max_body_bytes}"
            )));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        stream
            .read_exact(&mut out[start..])
            .map_err(|err| IpcError::storage(format!("读取 WebDAV chunk 负载失败: {err}")))?;
        let mut crlf = [0u8; 2];
        stream
            .read_exact(&mut crlf)
            .map_err(|err| IpcError::storage(format!("读取 WebDAV chunk 结尾失败: {err}")))?;
        if &crlf != b"\r\n" {
            return Err(IpcError::validation_failed("WebDAV chunk 结尾缺少 CRLF"));
        }
    }
    Ok(out)
}

fn percent_decode_segment(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn extract_whitelisted_names_from_propfind(xml: &str, subdir: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    let lower = xml.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(open_rel) = lower[cursor..].find('<') {
        let tag_start = cursor + open_rel;
        let Some(gt_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + gt_rel;
        let tag_inner = lower[tag_start + 1..tag_end].trim();
        cursor = tag_end + 1;

        let is_href_open = !tag_inner.starts_with('/')
            && !tag_inner.ends_with('/')
            && tag_inner
                .split_whitespace()
                .next()
                .map(|name| name == "href" || name.ends_with(":href"))
                .unwrap_or(false);
        if !is_href_open {
            continue;
        }

        let Some(close_rel) = lower[cursor..].find("</") else {
            break;
        };
        let content_end = cursor + close_rel;
        let raw_href = xml[cursor..content_end].trim();
        cursor = content_end + 2;

        // 剥离可能的 scheme://host 部分，仅取最后一段文件名。
        let path_part = if let Some(idx) = raw_href.find("://") {
            let after = &raw_href[idx + 3..];
            after.find('/').map(|p| &after[p..]).unwrap_or("")
        } else {
            raw_href
        };
        let trimmed_path = path_part.trim_end_matches('/');
        let Some(last_seg) = trimmed_path.rsplit('/').next() else {
            continue;
        };
        if last_seg.is_empty() || last_seg == subdir {
            continue;
        }
        let Some(decoded) = percent_decode_segment(last_seg) else {
            continue;
        };
        let rel = format!("{subdir}/{decoded}");
        if validate_remote_rel_path(&rel).is_ok() {
            names.insert(decoded);
        }
    }
    names.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::thread;
    use std::time::Duration;

    use rusqlite::params;

    use super::*;
    use crate::core::crypto::{PwdHmacKey, KEY_LEN};
    use crate::core::entities::{
        EntityAttributes, PlatformAccountAttributes, PlatformAccountStatus, SecretKind, SecretRef,
        ServiceType,
    };
    use crate::core::staging;
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use crate::core::sync::engine::{
        export_delta, get_config, list_conflict_entity_ids, scan_and_apply, trust_peer,
        update_config, SyncEnvironment,
    };
    use crate::core::sync::identity::{self, META_DEVICE_ID};
    use crate::ipc::{
        IpcErrorCode, ResolveStagingAction, ResolveStagingRequest, SyncConflictChoiceMode,
        SyncConflictFieldChoice, TrustSyncPeerRequest, UpdateSyncConfigRequest,
    };

    struct MockWebDavServer {
        endpoint: String,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockWebDavServer {
        fn start(
            expected_auth: Option<&str>,
            force_redirect: bool,
            oversized_body_len: Option<usize>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let files_bg = Arc::clone(&files);
            let stop_bg = Arc::clone(&stop);
            let expected_auth_hdr = expected_auth.map(|s| format!("Basic {}", base64_encode(s.as_bytes())));

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = handle_mock_conn(
                                &mut stream,
                                &files_bg,
                                expected_auth_hdr.as_deref(),
                                force_redirect,
                                oversized_body_len,
                            );
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                endpoint: format!("http://127.0.0.1:{port}/dav/vault"),
                files,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockWebDavServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn handle_mock_conn(
        stream: &mut TcpStream,
        files: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        expected_auth: Option<&str>,
        force_redirect: bool,
        oversized_body_len: Option<usize>,
    ) -> std::io::Result<()> {
        let mut header_buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = stream.read(&mut b)?;
            if n == 0 {
                return Ok(());
            }
            header_buf.push(b[0]);
            if header_buf.len() >= 4 && &header_buf[header_buf.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&header_buf[..header_buf.len() - 4]);
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");

        let mut content_len = 0usize;
        let mut auth_hdr: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("authorization") {
                    auth_hdr = Some(v.trim().to_string());
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            stream.read_exact(&mut body)?;
        }

        if force_redirect {
            stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        }

        if let Some(expected) = expected_auth {
            if auth_hdr.as_deref() != Some(expected) {
                stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
                return Ok(());
            }
        }

        if let Some(big_len) = oversized_body_len {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {big_len}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(hdr.as_bytes())?;
            return Ok(());
        }

        match method {
            "MKCOL" => {
                stream.write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
            "PUT" => {
                let key = path.trim_end_matches('/').to_string();
                files.lock().unwrap().insert(key, body);
                stream.write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
            "GET" => {
                let key = path.trim_end_matches('/').to_string();
                if let Some(data) = files.lock().unwrap().get(&key).cloned() {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    stream.write_all(hdr.as_bytes())?;
                    stream.write_all(&data)?;
                } else {
                    stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )?;
                }
            }
            "PROPFIND" => {
                let prefix = format!("{}/", path.trim_end_matches('/'));
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\">",
                );
                xml.push_str(&format!("<d:response><d:href>{prefix}</d:href></d:response>"));
                let guard = files.lock().unwrap();
                for k in guard.keys() {
                    if k.starts_with(&prefix) {
                        xml.push_str(&format!("<d:response><d:href>{k}</d:href></d:response>"));
                    }
                }
                xml.push_str("</d:multistatus>");
                let hdr = format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    xml.len()
                );
                stream.write_all(hdr.as_bytes())?;
                stream.write_all(xml.as_bytes())?;
            }
            _ => {
                stream.write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn webdav_endpoint_path_and_credential_security_gates() {
        // 1) 生产 URL 校验：拒绝明文 http://example.com、内联凭据、路径穿越
        assert!(parse_webdav_endpoint("http://example.com/dav").is_err());
        assert!(parse_webdav_endpoint("ftp://example.com/dav").is_err());
        assert!(parse_webdav_endpoint("https://user:pass@example.com/dav").is_err());
        assert!(parse_webdav_endpoint("https://example.com/dav?x=1").is_err());
        assert!(parse_webdav_endpoint("https://example.com/dav/../secret").is_err());
        let ok_ep = parse_webdav_endpoint("https://dav.example.com/anchor/sync/").unwrap();
        assert!(ok_ep.use_tls);
        assert_eq!(ok_ep.host, "dav.example.com");
        assert_eq!(ok_ep.port, 443);
        assert_eq!(ok_ep.base_path, "/anchor/sync");

        // 2) 文件名白名单与防穿越
        assert!(validate_remote_rel_path("peers/devA.peer.json").is_ok());
        assert!(validate_remote_rel_path("peers/devA.json").is_ok());
        assert!(validate_remote_rel_path("deltas/devA_00000001.avdelta").is_ok());
        assert!(validate_remote_rel_path(&format!("blobs/{}.avblob", "a".repeat(64))).is_ok());
        assert!(validate_remote_rel_path("vault.db").is_err());
        assert!(validate_remote_rel_path("peers/master.key").is_err());
        assert!(validate_remote_rel_path("peers/../evil.json").is_err());
        assert!(validate_remote_rel_path("deltas/devA_123.avdelta").is_err());
        assert!(validate_remote_rel_path("blobs/nothex.avblob").is_err());
        assert!(validate_remote_rel_path("other/devA.json").is_err());

        // 3) 凭据 Debug 全脱敏
        let creds = WebDavCredentials {
            username: "alice".to_string(),
            password: "Ultra-Secret-WebDav-Password!".to_string(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("alice"));
        assert!(!dbg.contains("Ultra-Secret-WebDav-Password!"));

        // 4) 超上限响应体与 302 重定向必须硬拦截
        let oversized_srv =
            MockWebDavServer::start(None, false, Some((MAX_PEER_BYTES + 1024) as usize));
        let client = WebDavClient::new(&oversized_srv.endpoint, None, None).unwrap();
        let err = client.get_file("peers/devA.peer.json").unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        let redirect_srv = MockWebDavServer::start(None, true, None);
        let redir_client = WebDavClient::new(&redirect_srv.endpoint, None, None).unwrap();
        let redir_err = redir_client.get_file("peers/devA.peer.json").unwrap_err();
        assert_eq!(redir_err.code, IpcErrorCode::ValidationFailed);
    }

    struct WebDavTestDevice {
        root: PathBuf,
        vault_dir: PathBuf,
        sync_cache_dir: PathBuf,
        db: SqlCipherDb,
        cold: ColdStore,
        pwd_hmac: PwdHmacKey,
    }

    impl WebDavTestDevice {
        fn new(tag: &str, device_id: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "av-webdav-test-{tag}-{device_id}-{}-{nanos}",
                std::process::id()
            ));
            let vault_dir = root.join("vault");
            let sync_cache_dir = root.join("sync_cache");
            fs::create_dir_all(&vault_dir).unwrap();
            fs::create_dir_all(&sync_cache_dir).unwrap();
            let mut db = SqlCipherDb::open(&vault_dir.join("vault.db"), &[0x11; KEY_LEN]).unwrap();
            db.initialize().unwrap();
            identity::upsert_meta(db.conn(), META_DEVICE_ID, device_id).unwrap();
            identity::upsert_meta(db.conn(), "vault_id", "vault_webdav_r3_2").unwrap();
            let cold = ColdStore::new(&vault_dir, [0x22; KEY_LEN]).unwrap();
            let pwd_hmac = PwdHmacKey::from_bytes([0x33; KEY_LEN]);
            Self {
                root,
                vault_dir,
                sync_cache_dir,
                db,
                cold,
                pwd_hmac,
            }
        }

        fn env(&self, now_ms: i64) -> SyncEnvironment<'_> {
            SyncEnvironment {
                db: &self.db,
                cold: &self.cold,
                pwd_hmac: &self.pwd_hmac,
                sync_key: &[0x77; KEY_LEN],
                vault_id: "vault_webdav_r3_2",
                data_dir: &self.vault_dir,
                now_ms,
            }
        }

        fn insert_platform(&self, id: &str, name: &str, password: &str, now_ms: i64) {
            let blob = self.cold.put(password.as_bytes(), None).unwrap();
            let attrs = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: name.to_string(),
                service_type: ServiceType::CloudServers,
                login_url: Some("https://cloud.example.com".to_string()),
                login_method: None,
                primary_email_id: None,
                handle: Some("ops".to_string()),
                password_ref: Some(SecretRef {
                    kind: SecretKind::Password,
                    cold_blob_id: blob.blob_id,
                    hint: None,
                }),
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
                notes: Some("init".to_string()),
            });
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                     created_at, updated_at, version) \
                     VALUES (?1, 'platform_account', ?2, 'normal', ?3, ?4, ?4, 1);",
                    params![id, name, serde_json::to_string(&attrs).unwrap(), now_ms],
                )
                .unwrap();
        }

        fn update_platform_name_and_notes(
            &self,
            id: &str,
            new_name: &str,
            new_notes: Option<&str>,
            now_ms: i64,
        ) {
            let raw: String = self
                .db
                .conn()
                .query_row(
                    "SELECT attributes_json FROM entities WHERE id = ?1;",
                    [id],
                    |row| row.get(0),
                )
                .unwrap();
            let mut attrs: EntityAttributes = serde_json::from_str(&raw).unwrap();
            if let EntityAttributes::PlatformAccount(ref mut acct) = attrs {
                acct.platform_name = new_name.to_string();
                if let Some(notes) = new_notes {
                    acct.notes = Some(notes.to_string());
                }
            }
            self.db
                .conn()
                .execute(
                    "UPDATE entities SET display_name = ?2, attributes_json = ?3, \
                     updated_at = ?4, version = version + 1 WHERE id = ?1;",
                    params![id, new_name, serde_json::to_string(&attrs).unwrap(), now_ms],
                )
                .unwrap();
        }

        fn read_platform(&self, id: &str) -> (String, String, Option<String>) {
            let (name, raw): (String, String) = self
                .db
                .conn()
                .query_row(
                    "SELECT display_name, attributes_json FROM entities WHERE id = ?1;",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            let attrs: EntityAttributes = serde_json::from_str(&raw).unwrap();
            let EntityAttributes::PlatformAccount(acct) = attrs else {
                panic!("expected platform account");
            };
            let pwd = self
                .cold
                .get(&acct.password_ref.unwrap().cold_blob_id)
                .unwrap();
            (name, String::from_utf8(pwd).unwrap(), acct.notes)
        }
    }

    impl Drop for WebDavTestDevice {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn webdav_disabled_never_touches_network_and_dto_never_exposes_password() {
        let dev = WebDavTestDevice::new("disabled", "devOff");
        let cfg = update_config(
            &dev.env(1_000),
            UpdateSyncConfigRequest {
                enabled: Some(true),
                sync_folder_path: Some(dev.sync_cache_dir.to_string_lossy().to_string()),
                clear_sync_folder: false,
                device_name: Some("OfflineNode".to_string()),
                exclude_mail_messages: None,
                webdav_enabled: Some(false),
                webdav_endpoint: Some("https://127.0.0.1:1/unreachable".to_string()),
                webdav_username: Some("syncuser".to_string()),
                webdav_password: Some("WebDav-Top-Secret-Never-Leak".to_string()),
                clear_webdav_password: false,
                webdav_tls_pinned_sha256: None,
            },
        )
        .unwrap();

        assert!(!cfg.webdav_enabled);
        assert!(cfg.webdav_has_password);
        let serialized_dto = serde_json::to_string(&cfg).unwrap();
        assert!(!serialized_dto.contains("WebDav-Top-Secret-Never-Leak"));

        // 即使配置了不可达 endpoint，只要 webdav_enabled == false，导出与扫描绝不触碰网络。
        dev.insert_platform("ent_off_1", "OfflineAcct", "LocalOnlyPwd!", 1_100);
        let exp = export_delta(&dev.env(1_200)).unwrap();
        assert_eq!(exp.exported_seq, 1);
        let scan = scan_and_apply(&dev.env(1_300)).unwrap();
        assert_eq!(scan.applied_deltas, 0);

        let loaded = get_config(&dev.env(1_400)).unwrap();
        assert!(loaded.webdav_has_password);
        assert!(!loaded.webdav_enabled);
    }

    #[test]
    fn webdav_end_to_end_dual_device_sync_conflict_staging_and_convergence() {
        let server = MockWebDavServer::start(Some("dav_user:dav_pass_99"), false, None);
        let dev_a = WebDavTestDevice::new("e2e", "devA");
        let dev_b = WebDavTestDevice::new("e2e", "devB");

        let configure = |dev: &WebDavTestDevice, name: &str| {
            update_config(
                &dev.env(1_000),
                UpdateSyncConfigRequest {
                    enabled: Some(true),
                    sync_folder_path: Some(dev.sync_cache_dir.to_string_lossy().to_string()),
                    clear_sync_folder: false,
                    device_name: Some(name.to_string()),
                    exclude_mail_messages: None,
                    webdav_enabled: Some(true),
                    webdav_endpoint: Some(server.endpoint.clone()),
                    webdav_username: Some("dav_user".to_string()),
                    webdav_password: Some("dav_pass_99".to_string()),
                    clear_webdav_password: false,
                    webdav_tls_pinned_sha256: None,
                },
            )
            .unwrap();
        };
        configure(&dev_a, "Workstation-A");
        configure(&dev_b, "Laptop-B");

        // 1) 设备 A 写入账号并经 WebDAV 导出推送密文分片
        dev_a.insert_platform("ent_dav_1", "Cloud-Init", "WebDav-Secret-Pass#2026", 1_100);
        let exp_a1 = export_delta(&dev_a.env(1_200)).unwrap();
        assert_eq!(exp_a1.exported_seq, 1);
        assert_eq!(exp_a1.blob_count, 1);

        // 验证 WebDAV 服务端内存中仅存密文，零明文密码泄露
        {
            let store = server.files.lock().unwrap();
            assert!(store.keys().any(|k| k.ends_with(".avdelta")));
            assert!(store.keys().any(|k| k.ends_with(".avblob")));
            assert!(store.keys().any(|k| k.ends_with(".peer.json")));
            for bytes in store.values() {
                let text = String::from_utf8_lossy(bytes);
                assert!(
                    !text.contains("WebDav-Secret-Pass#2026"),
                    "WebDAV 服务端绝不得出现任何明文密码"
                );
            }
        }

        // 2) 设备 B 从 WebDAV 拉取发现 A、信任 A 并应用
        let disc_b = scan_and_apply(&dev_b.env(1_300)).unwrap();
        assert_eq!(disc_b.untrusted_peers_discovered, 1);
        trust_peer(
            &dev_b.env(1_310),
            TrustSyncPeerRequest {
                device_id: "devA".to_string(),
                trusted: true,
                clear_fork_quarantine: None,
            },
        )
        .unwrap();
        let apply_b1 = scan_and_apply(&dev_b.env(1_320)).unwrap();
        assert_eq!(apply_b1.applied_deltas, 1);
        assert_eq!(
            dev_b.read_platform("ent_dav_1"),
            (
                "Cloud-Init".to_string(),
                "WebDav-Secret-Pass#2026".to_string(),
                Some("init".to_string())
            )
        );

        // 3) 双端并发修改同一实体同一字段，A 推送至 WebDAV，B 拉取必须触发 sync_conflict 入闸
        dev_a.update_platform_name_and_notes("ent_dav_1", "Cloud-From-A", None, 1_400);
        let exp_a2 = export_delta(&dev_a.env(1_410)).unwrap();
        assert_eq!(exp_a2.exported_seq, 2);

        dev_b.update_platform_name_and_notes("ent_dav_1", "Cloud-From-B", None, 1_420);
        let apply_b2 = scan_and_apply(&dev_b.env(1_450)).unwrap();
        assert_eq!(apply_b2.applied_deltas, 1);
        assert_eq!(apply_b2.conflicts_staged, 1);
        // B 本机数据绝不被静默覆盖
        assert_eq!(
            dev_b.read_platform("ent_dav_1"),
            (
                "Cloud-From-B".to_string(),
                "WebDav-Secret-Pass#2026".to_string(),
                Some("init".to_string())
            )
        );
        assert_eq!(
            list_conflict_entity_ids(&dev_b.env(1_460)).unwrap().entity_ids,
            vec!["ent_dav_1".to_string()]
        );

        // 4) 调用既有 resolve_staging_proposal 完成纵向 Diff 裁决并再次导出回推 WebDAV
        let (proposal_id, source): (String, String) = dev_b
            .db
            .conn()
            .query_row(
                "SELECT id, source FROM staging_proposals WHERE status = 'pending' LIMIT 1;",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(source, "sync_conflict");

        let resolved = staging::resolve_staging_proposal_with_pwd_hmac(
            &dev_b.db,
            &dev_b.cold,
            Some(&dev_b.pwd_hmac),
            &ResolveStagingRequest {
                proposal_id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("user_b".to_string()),
                note: Some("accept remote resolution and converge".to_string()),
                conflict_resolutions: vec![
                    SyncConflictFieldChoice {
                        field: "display_name".to_string(),
                        choice: SyncConflictChoiceMode::UseRemote,
                        manual_value: None,
                    },
                    SyncConflictFieldChoice {
                        field: "attributes.platform_name".to_string(),
                        choice: SyncConflictChoiceMode::UseRemote,
                        manual_value: None,
                    },
                ],
            },
        )
        .unwrap();
        assert_eq!(resolved.applied_entity_ids, vec!["ent_dav_1".to_string()]);
        dev_b.update_platform_name_and_notes(
            "ent_dav_1",
            "Cloud-From-A",
            Some("converged-by-b"),
            1_400,
        );
        assert_eq!(
            dev_b.read_platform("ent_dav_1"),
            (
                "Cloud-From-A".to_string(),
                "WebDav-Secret-Pass#2026".to_string(),
                Some("converged-by-b".to_string())
            )
        );

        let exp_b1 = export_delta(&dev_b.env(1_500)).unwrap();
        assert_eq!(exp_b1.exported_seq, 1);
        assert!(!exp_b1.skipped_no_changes);

        // 5) 设备 A 从 WebDAV 拉取并信任 B，双方最终收敛一致
        let disc_a = scan_and_apply(&dev_a.env(1_550)).unwrap();
        assert_eq!(disc_a.untrusted_peers_discovered, 1);
        trust_peer(
            &dev_a.env(1_560),
            TrustSyncPeerRequest {
                device_id: "devB".to_string(),
                trusted: true,
                clear_fork_quarantine: None,
            },
        )
        .unwrap();
        let apply_a = scan_and_apply(&dev_a.env(1_570)).unwrap();
        assert_eq!(apply_a.applied_deltas, 1);
        assert_eq!(apply_a.conflicts_staged, 0);
        assert_eq!(
            dev_a.read_platform("ent_dav_1"),
            (
                "Cloud-From-A".to_string(),
                "WebDav-Secret-Pass#2026".to_string(),
                Some("converged-by-b".to_string())
            )
        );

        let _ = Path::new(&dev_a.root);
    }
}
