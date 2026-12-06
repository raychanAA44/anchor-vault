//! Anchor Vault `mail-bridge` isolated read-only IMAP / OAuth / Worker sidecar.
//!
//! Wire contract: framed NDJSON over stdin/stdout. Every frame carries
//! `{ frame_version: 1, req_id, seq, is_final, op, ... }`. Credentials are
//! never logged and never cross the process boundary except inside a single
//! request frame.

mod http;
mod images;
mod imap_fetcher;
mod protocol;
mod socks5;
mod tls;

use std::io::{self, BufRead, Write};

use serde_json::{json, Value};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::imap_fetcher::{FetchCursor, ImapFetcher, MailFetcher};
use crate::protocol::{
    base64_encode, Frame, OAuthTokenParams, RemoteImageParams, SyncChannelParams, WorkerSyncParams,
    BRIDGE_PROTOCOL_VERSION, FRAME_VERSION, MAX_FRAME_BYTES,
};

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
    #[error("http error: {0}")]
    Http(String),
    #[error("frame too large: {0}")]
    FrameTooLarge(String),
    #[error("oauth error: {0}")]
    OAuth(String),
    #[error("image error: {0}")]
    Image(String),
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
            BridgeError::Http(_) => "http",
            BridgeError::FrameTooLarge(_) => "frame_too_large",
            BridgeError::OAuth(_) => "oauth",
            BridgeError::Image(_) => "image",
        }
    }
}

pub const MAX_MESSAGE_BASE64_ESTIMATE: usize = MAX_FRAME_BYTES - 16 * 1024;

/// Bounded NDJSON reader. Rejects a frame as soon as the running byte count
/// would exceed [`MAX_FRAME_BYTES`], so an attacker-controlled pipe can never
/// force an unbounded allocation.
pub struct BoundedFrameReader<R> {
    inner: R,
}

impl<R: BufRead> BoundedFrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    pub fn read_line(&mut self) -> Result<Option<Vec<u8>>, BridgeError> {
        let mut line: Vec<u8> = Vec::with_capacity(8 * 1024);
        loop {
            let available = self.inner.fill_buf()?;
            if available.is_empty() {
                if line.is_empty() {
                    return Ok(None);
                }
                return Err(BridgeError::Protocol(
                    "协议帧在换行前提前 EOF".to_string(),
                ));
            }
            if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
                let take = position + 1;
                if line.len() + take > MAX_FRAME_BYTES {
                    line.zeroize();
                    return Err(BridgeError::FrameTooLarge(format!(
                        "协议帧超过 {MAX_FRAME_BYTES} 字节上限"
                    )));
                }
                line.extend_from_slice(&available[..take]);
                self.inner.consume(take);
                return Ok(Some(line));
            }
            if line.len() + available.len() > MAX_FRAME_BYTES {
                line.zeroize();
                return Err(BridgeError::FrameTooLarge(format!(
                    "协议帧超过 {MAX_FRAME_BYTES} 字节上限"
                )));
            }
            let consumed = available.len();
            line.extend_from_slice(available);
            self.inner.consume(consumed);
        }
    }
}

/// 有界序列化缓冲：在写入超过帧上限的第一个字节处立即失败，
/// 绝不先全量分配再判长。离开作用域时清零协议明文。
#[derive(Zeroize, ZeroizeOnDrop)]
struct BoundedVecWriter {
    buf: Vec<u8>,
    #[zeroize(skip)]
    limit: usize,
    #[zeroize(skip)]
    overflowed: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            overflowed: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let next = match self.buf.len().checked_add(chunk.len()) {
            Some(next) => next,
            None => {
                self.overflowed = true;
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "frame_too_large: length overflow",
                ));
            }
        };
        if next > self.limit {
            self.overflowed = true;
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("frame_too_large: {next} > {}", self.limit),
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_frame(frame: &Frame) -> Result<BoundedVecWriter, BridgeError> {
    let mut writer = BoundedVecWriter::new(MAX_FRAME_BYTES);
    if let Err(err) = serde_json::to_writer(&mut writer, frame) {
        if writer.overflowed {
            return Err(BridgeError::FrameTooLarge(format!(
                "出站协议帧超过 {MAX_FRAME_BYTES} 字节上限"
            )));
        }
        return Err(BridgeError::Protocol(format!("协议序列化失败: {err}")));
    }
    Ok(writer)
}

fn write_frame(out: &mut dyn Write, frame: &Frame) -> Result<(), BridgeError> {
    let mut encoded = serialize_frame(frame)?;
    let result = out
        .write_all(&encoded.buf)
        .and_then(|_| out.write_all(b"\n"))
        .and_then(|_| out.flush())
        .map_err(BridgeError::Io);
    encoded.zeroize();
    result
}

fn write_error(out: &mut dyn Write, req_id: u64, seq: u32, err: &BridgeError) {
    let frame = Frame::stream(
        req_id,
        seq,
        true,
        "error",
        json!({"code": err.code(), "message": err.to_string()}),
    );
    let _ = write_frame(out, &frame);
}


fn handle_sync(
    req_id: u64,
    out: &mut dyn Write,
    mut params: SyncChannelParams,
) -> Result<(), BridgeError> {
    if params.channel_id.trim().is_empty() {
        return Err(BridgeError::Protocol("channel_id 不得为空".to_string()));
    }
    if params.folder.trim().is_empty() {
        return Err(BridgeError::Protocol("folder 不得为空".to_string()));
    }
    if params.host.trim().is_empty() || params.port == 0 {
        return Err(BridgeError::Protocol("IMAP host/port 非法".to_string()));
    }

    let mut fetcher = ImapFetcher::connect_and_login(&params)?;
    // Credentials are no longer needed after authentication.
    params.zeroize_credentials();

    let cursor = FetchCursor {
        folder: params.folder.clone(),
        stored_uidvalidity: params.uidvalidity,
        last_uid: params.last_uid,
        max_messages: params.max_messages.clamp(1, 500),
    };
    let batch = fetcher.fetch_since(cursor)?;

    let mut seq = 0u32;
    let mut fetched = 0u32;
    let mut skipped = 0u32;
    for message in &batch.messages {
        // Estimate before base64 to avoid allocating a multi-megabyte String
        // for an EML that can never fit in one frame.
        let estimate = message.raw_eml.len().div_ceil(3) * 4 + 4096;
        if estimate > MAX_MESSAGE_BASE64_ESTIMATE {
            let frame = Frame::stream(
                req_id,
                seq,
                false,
                "sync_message_error",
                json!({
                    "channel_id": params.channel_id.clone(),
                    "uid": message.uid,
                    "reason": "message_exceeds_frame_limit",
                }),
            );
            write_frame(out, &frame)?;
            seq = seq.saturating_add(1);
            skipped = skipped.saturating_add(1);
            continue;
        }
        let frame = Frame::stream(
            req_id,
            seq,
            false,
            "sync_message",
            json!({
                "channel_id": params.channel_id.clone(),
                "uidvalidity": batch.uidvalidity,
                "uid": message.uid,
                "raw_message_base64": base64_encode(&message.raw_eml),
            }),
        );
        match serialize_frame(&frame) {
            Ok(_) => {
                write_frame(out, &frame)?;
                seq = seq.saturating_add(1);
                fetched = fetched.saturating_add(1);
            }
            Err(BridgeError::FrameTooLarge(_)) => {
                let frame = Frame::stream(
                    req_id,
                    seq,
                    false,
                    "sync_message_error",
                    json!({
                        "channel_id": params.channel_id.clone(),
                        "uid": message.uid,
                        "reason": "message_exceeds_frame_limit",
                    }),
                );
                write_frame(out, &frame)?;
                seq = seq.saturating_add(1);
                skipped = skipped.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }

    write_frame(
        out,
        &Frame::stream(
            req_id,
            seq,
            true,
            "sync_completed",
            json!({
                "channel_id": params.channel_id.clone(),
                "uidvalidity": batch.uidvalidity,
                "fetched_count": fetched,
                "uidvalidity_reset": batch.uidvalidity_reset,
                "skipped_count": skipped,
            }),
        ),
    )?;
    let _ = fetcher.logout();
    Ok(())
}

fn decode_base64(input: &str) -> Result<Vec<u8>, BridgeError> {
    const TABLE: &[u8; 128] = &{
        let mut table = [255u8; 128];
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut index = 0usize;
        while index < alphabet.len() {
            table[alphabet[index] as usize] = index as u8;
            index += 1;
        }
        table
    };
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(BridgeError::Protocol("Base64 长度非法".to_string()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut values = [0u8; 4];
        let mut padding = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                if index < 2 {
                    return Err(BridgeError::Protocol("Base64 填充非法".to_string()));
                }
                padding += 1;
                values[index] = 0;
            } else if *byte < 128 && TABLE[*byte as usize] != 255 {
                values[index] = TABLE[*byte as usize];
            } else {
                return Err(BridgeError::Protocol("Base64 字符非法".to_string()));
            }
        }
        if padding > 2 {
            return Err(BridgeError::Protocol("Base64 填充非法".to_string()));
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if padding < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        }
        if padding == 0 {
            out.push((values[2] << 6) | values[3]);
        }
    }
    Ok(out)
}

fn handle_worker(
    req_id: u64,
    out: &mut dyn Write,
    mut params: WorkerSyncParams,
) -> Result<(), BridgeError> {
    if params.channel_id.trim().is_empty() {
        return Err(BridgeError::Protocol("channel_id 不得为空".to_string()));
    }
    params
        .proxy
        .validate_present()
        .map_err(BridgeError::ProxyRequired)?;
    http::validate_https_url(&params.endpoint_url).map_err(BridgeError::Http)?;

    let authorization = format!("Bearer {}", params.bearer_token);
    let limits = http::HttpLimits::new(16 * 1024 * 1024, params.timeout_ms);
    let response = http::get(
        &params.proxy,
        &params.endpoint_url,
        &[
            ("Authorization", authorization.as_str()),
            ("Accept", "application/json"),
        ],
        limits,
    )?;
    params.bearer_token.zeroize();
    if response.status != 200 {
        return Err(BridgeError::Http(format!(
            "Cloudflare Worker 返回 HTTP {}",
            response.status
        )));
    }
    let payload: Value = serde_json::from_slice(&response.body)
        .map_err(|_| BridgeError::OAuth("Worker 响应不是合法 JSON".to_string()))?;
    let items = payload
        .get("messages")
        .and_then(Value::as_array)
        .or_else(|| payload.as_array())
        .ok_or_else(|| BridgeError::OAuth("Worker 响应缺少 messages 数组".to_string()))?;

    struct Incoming {
        uid: u32,
        raw_eml: Vec<u8>,
    }
    let mut incoming: Vec<Incoming> = Vec::new();
    for item in items {
        let Some(uid) = item.get("uid").and_then(Value::as_u64) else {
            continue;
        };
        if uid > u32::MAX as u64 || uid < params.last_uid as u64 {
            continue;
        }
        let raw = if let Some(encoded) = item.get("raw_eml_base64").and_then(Value::as_str) {
            match decode_base64(encoded) {
                Ok(raw) => raw,
                Err(_) => continue,
            }
        } else if let Some(text) = item.get("raw_eml").and_then(Value::as_str) {
            text.as_bytes().to_vec()
        } else {
            continue;
        };
        if uid as u32 <= params.last_uid {
            continue;
        }
        incoming.push(Incoming {
            uid: uid as u32,
            raw_eml: raw,
        });
    }
    incoming.sort_by_key(|item| item.uid);
    let max_messages = params.max_messages.clamp(1, 200) as usize;
    incoming.truncate(max_messages);

    let mut seq = 0u32;
    let mut fetched = 0u32;
    let mut skipped = 0u32;
    for message in &incoming {
        let estimate = message.raw_eml.len().div_ceil(3) * 4 + 4096;
        if estimate > MAX_MESSAGE_BASE64_ESTIMATE {
            write_frame(
                out,
                &Frame::stream(
                    req_id,
                    seq,
                    false,
                    "sync_message_error",
                    json!({
                        "channel_id": params.channel_id.clone(),
                        "uid": message.uid,
                        "reason": "message_exceeds_frame_limit",
                    }),
                ),
            )?;
            seq = seq.saturating_add(1);
            skipped = skipped.saturating_add(1);
            continue;
        }
        write_frame(
            out,
            &Frame::stream(
                req_id,
                seq,
                false,
                "sync_message",
                json!({
                    "channel_id": params.channel_id.clone(),
                    "uidvalidity": 0,
                    "uid": message.uid,
                    "raw_message_base64": base64_encode(&message.raw_eml),
                }),
            ),
        )?;
        seq = seq.saturating_add(1);
        fetched = fetched.saturating_add(1);
    }
    write_frame(
        out,
        &Frame::stream(
            req_id,
            seq,
            true,
            "sync_completed",
            json!({
                "channel_id": params.channel_id.clone(),
                "uidvalidity": 0,
                "fetched_count": fetched,
                "uidvalidity_reset": false,
                "skipped_count": skipped,
            }),
        ),
    )?;
    Ok(())
}

fn token_endpoint_for(provider: &str) -> Option<&'static str> {
    match provider {
        "gmail_oauth2" => Some("https://oauth2.googleapis.com/token"),
        "outlook_oauth2" => {
            Some("https://login.microsoftonline.com/common/oauth2/v2.0/token")
        }
        _ => None,
    }
}

fn handle_oauth(
    req_id: u64,
    out: &mut dyn Write,
    params: OAuthTokenParams,
) -> Result<(), BridgeError> {
    let expected = token_endpoint_for(&params.provider)
        .ok_or_else(|| BridgeError::OAuth("不支持的 OAuth provider".to_string()))?;
    if params.token_endpoint != expected {
        return Err(BridgeError::OAuth("OAuth token endpoint 不在白名单".to_string()));
    }
    params
        .proxy
        .validate_present()
        .map_err(BridgeError::ProxyRequired)?;
    match params.grant_type.as_str() {
        "authorization_code" => {
            if params.code.as_deref().unwrap_or("").is_empty() {
                return Err(BridgeError::OAuth("authorization_code 缺少 code".to_string()));
            }
            if params.redirect_uri.trim().is_empty() {
                return Err(BridgeError::OAuth("authorization_code 缺少 redirect_uri".to_string()));
            }
        }
        "refresh_token" => {
            if params.refresh_token.as_deref().unwrap_or("").is_empty() {
                return Err(BridgeError::OAuth("refresh_token 授权缺少 refresh_token".to_string()));
            }
        }
        _ => return Err(BridgeError::OAuth("不支持的 grant_type".to_string())),
    }

    let mut fields: Vec<(&str, &str)> = vec![
        ("grant_type", params.grant_type.as_str()),
        ("client_id", params.client_id.as_str()),
    ];
    if let Some(secret) = params.client_secret.as_deref() {
        fields.push(("client_secret", secret));
    }
    if let Some(code) = params.code.as_deref() {
        fields.push(("code", code));
        fields.push(("redirect_uri", params.redirect_uri.as_str()));
    }
    if let Some(verifier) = params.code_verifier.as_deref() {
        fields.push(("code_verifier", verifier));
    }
    if let Some(refresh) = params.refresh_token.as_deref() {
        fields.push(("refresh_token", refresh));
    }

    let limits = http::HttpLimits::new(256 * 1024, params.timeout_ms);
    let response = http::post_form(&params.proxy, &params.token_endpoint, &fields, limits)?;
    if response.status != 200 {
        return Err(BridgeError::OAuth(format!(
            "OAuth token endpoint 返回 HTTP {}",
            response.status
        )));
    }
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|_| BridgeError::OAuth("OAuth token 响应不是合法 JSON".to_string()))?;
    if let Some(error) = value.get("error").and_then(Value::as_str) {
        // Provider error codes are not secrets, but descriptions could echo
        // request material. Return only a bounded code.
        let safe = error
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
            .take(64)
            .collect::<String>();
        return Err(BridgeError::OAuth(format!("OAuth provider error: {safe}")));
    }
    let access_token = value
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| BridgeError::OAuth("OAuth 响应缺少 access_token".to_string()))?;
    let mut body = json!({
        "access_token": access_token,
        "expires_in": value.get("expires_in").and_then(Value::as_u64),
        "token_type": value.get("token_type").and_then(Value::as_str),
        "scope": value.get("scope").and_then(Value::as_str),
    });
    if let Some(refresh) = value.get("refresh_token").and_then(Value::as_str) {
        body["refresh_token"] = Value::String(refresh.to_string());
    }
    write_frame(
        out,
        &Frame::stream(req_id, 0, true, "oauth_token", body),
    )?;
    Ok(())
}

fn handle_remote_images(
    req_id: u64,
    out: &mut dyn Write,
    params: RemoteImageParams,
) -> Result<(), BridgeError> {
    params
        .proxy
        .validate_present()
        .map_err(BridgeError::ProxyRequired)?;
    let timeout_ms = params.timeout_ms.clamp(1, 30_000);
    let deadline = socks5::Deadline::after(timeout_ms);
    let mut seq = 0u32;
    let mut fetched = 0u32;
    let mut failed = 0u32;
    let mut total_bytes = 0u64;
    let mut total_frame_pixels = 0u64;

    for (position, slot) in params.slots.iter().enumerate() {
        let failure = if !images::is_slot_within_cap(position) {
            Some("too_many_images".to_string())
        } else if deadline.expired() {
            Some("deadline_exceeded".to_string())
        } else if http::validate_https_url(&slot.url).is_err() {
            Some("invalid_url".to_string())
        } else {
            None
        };
        if let Some(reason) = failure {
            write_frame(
                out,
                &Frame::stream(
                    req_id,
                    seq,
                    false,
                    "remote_image_failure",
                    json!({"slot_index": slot.slot_index, "reason": reason}),
                ),
            )?;
            seq = seq.saturating_add(1);
            failed = failed.saturating_add(1);
            continue;
        }

        let limits = http::HttpLimits::from_deadline(2 * 1024 * 1024, deadline);
        let response = match http::get(
            &params.proxy,
            &slot.url,
            &[(
                "Accept",
                "image/png, image/jpeg, image/gif, image/webp",
            )],
            limits,
        ) {
            Ok(response) => response,
            Err(err) => {
                write_frame(
                    out,
                    &Frame::stream(
                        req_id,
                        seq,
                        false,
                        "remote_image_failure",
                        json!({"slot_index": slot.slot_index, "reason": sanitize_reason(&err)}),
                    ),
                )?;
                seq = seq.saturating_add(1);
                failed = failed.saturating_add(1);
                continue;
            }
        };
        if response.status != 200 {
            write_frame(
                out,
                &Frame::stream(
                    req_id,
                    seq,
                    false,
                    "remote_image_failure",
                    json!({"slot_index": slot.slot_index, "reason": format!("http_status_{}", response.status)}),
                ),
            )?;
            seq = seq.saturating_add(1);
            failed = failed.saturating_add(1);
            continue;
        }
        let image = match images::inspect(&response.body) {
            Ok(image) => image,
            Err(reason) => {
                write_frame(
                    out,
                    &Frame::stream(
                        req_id,
                        seq,
                        false,
                        "remote_image_failure",
                        json!({"slot_index": slot.slot_index, "reason": reason}),
                    ),
                )?;
                seq = seq.saturating_add(1);
                failed = failed.saturating_add(1);
                continue;
            }
        };
        let next_bytes = match images::check_batch_bytes(
            total_bytes,
            response.body.len() as u64,
        ) {
            Ok(total) => total,
            Err(reason) => {
                write_frame(
                    out,
                    &Frame::stream(
                        req_id,
                        seq,
                        false,
                        "remote_image_failure",
                        json!({"slot_index": slot.slot_index, "reason": reason}),
                    ),
                )?;
                seq = seq.saturating_add(1);
                failed = failed.saturating_add(1);
                continue;
            }
        };
        let next_pixels = match images::check_batch_pixel_budget(total_frame_pixels, &image) {
            Ok(total) => total,
            Err(reason) => {
                write_frame(
                    out,
                    &Frame::stream(
                        req_id,
                        seq,
                        false,
                        "remote_image_failure",
                        json!({"slot_index": slot.slot_index, "reason": reason}),
                    ),
                )?;
                seq = seq.saturating_add(1);
                failed = failed.saturating_add(1);
                continue;
            }
        };

        let frame = Frame::stream(
            req_id,
            seq,
            false,
            "remote_image",
            json!({
                "slot_index": slot.slot_index,
                "mime": image.mime,
                "data_uri": images::data_uri(image.mime, &response.body),
                "width": image.width,
                "height": image.height,
                "byte_len": response.body.len() as u64,
                "total_frame_pixels": image.frame_pixels,
            }),
        );
        match serialize_frame(&frame) {
            Ok(_) => {
                write_frame(out, &frame)?;
                total_bytes = next_bytes;
                total_frame_pixels = next_pixels;
                fetched = fetched.saturating_add(1);
            }
            Err(BridgeError::FrameTooLarge(_)) => {
                failed = failed.saturating_add(1);
                write_frame(
                    out,
                    &Frame::stream(
                        req_id,
                        seq,
                        false,
                        "remote_image_failure",
                        json!({"slot_index": slot.slot_index, "reason": "frame_too_large"}),
                    ),
                )?;
            }
            Err(err) => return Err(err),
        }
        seq = seq.saturating_add(1);
    }

    write_frame(
        out,
        &Frame::stream(
            req_id,
            seq,
            true,
            "remote_images_completed",
            json!({
                "fetched_count": fetched,
                "failed_count": failed,
                "total_bytes": total_bytes,
                "total_frame_pixels": total_frame_pixels,
            }),
        ),
    )?;
    Ok(())
}

fn sanitize_reason(err: &BridgeError) -> String {
    match err {
        BridgeError::FrameTooLarge(_) => "frame_too_large".to_string(),
        BridgeError::Http(message) if message.contains("截止时间") => {
            "deadline_exceeded".to_string()
        }
        BridgeError::Http(_) => "http_error".to_string(),
        BridgeError::TlsValidation(_) => "tls_validation_failed".to_string(),
        BridgeError::Tls(_) => "tls_error".to_string(),
        BridgeError::ProxyRequired(_) => "proxy_required".to_string(),
        BridgeError::Proxy(_) => "proxy_error".to_string(),
        BridgeError::Io(err) if err.kind() == io::ErrorKind::TimedOut => {
            "deadline_exceeded".to_string()
        }
        BridgeError::Io(_) => "io_error".to_string(),
        _ => "image_fetch_failed".to_string(),
    }
}

fn process_request(
    request: &Frame,
    out: &mut dyn Write,
) -> Result<(), BridgeError> {
    let req_id = request.req_id;
    match request.op.as_str() {
        "sync_channel" => {
            let params: SyncChannelParams = request
                .parse_body()
                .map_err(BridgeError::Protocol)?;
            handle_sync(req_id, out, params)
        }
        "worker_sync" => {
            let params: WorkerSyncParams = request
                .parse_body()
                .map_err(BridgeError::Protocol)?;
            handle_worker(req_id, out, params)
        }
        "oauth_token" => {
            let params: OAuthTokenParams = request
                .parse_body()
                .map_err(BridgeError::Protocol)?;
            handle_oauth(req_id, out, params)
        }
        "fetch_remote_images" => {
            let params: RemoteImageParams = request
                .parse_body()
                .map_err(BridgeError::Protocol)?;
            handle_remote_images(req_id, out, params)
        }
        other => Err(BridgeError::Protocol(format!(
            "未知协议操作: {other}"
        ))),
    }
}

/// Process one parsed frame. Returns `Ok(true)` when the process must exit 0.
fn process_line(
    line: &[u8],
    handshaken: &mut bool,
    out: &mut dyn Write,
) -> Result<bool, BridgeError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| BridgeError::Protocol("协议帧不是合法 UTF-8".to_string()))?;
    let request: Frame = serde_json::from_str(text)
        .map_err(|err| BridgeError::Protocol(format!("无法解析协议帧: {err}")))?;
    if request.frame_version != FRAME_VERSION {
        return Err(BridgeError::Protocol(format!(
            "frame_version 必须为 {FRAME_VERSION}"
        )));
    }

    if !*handshaken {
        if request.op != "handshake" {
            return Err(BridgeError::Protocol(
                "握手完成前拒绝任何凭据/同步帧".to_string(),
            ));
        }
        let protocol_version = request.get_str("protocol_version").unwrap_or_default();
        let accepted = protocol_version == BRIDGE_PROTOCOL_VERSION;
        write_frame(
            out,
            &Frame::stream(
                request.req_id,
                0,
                true,
                "handshake_ack",
                json!({
                    "protocol_version": BRIDGE_PROTOCOL_VERSION,
                    "accepted": accepted,
                }),
            ),
        )?;
        if !accepted {
            return Err(BridgeError::Protocol(format!(
                "协议版本不匹配（收到 {protocol_version}）"
            )));
        }
        *handshaken = true;
        return Ok(false);
    }

    if request.op == "shutdown" {
        write_frame(
            out,
            &Frame::stream(
                request.req_id,
                0,
                true,
                "shutdown_ack",
                json!({}),
            ),
        )?;
        return Ok(true);
    }
    if request.seq != 0 || !request.is_final {
        return Err(BridgeError::Protocol(
            "请求帧必须 seq=0 且 is_final=true".to_string(),
        ));
    }
    if request.op == "handshake" {
        return Err(BridgeError::Protocol("重复握手被拒绝".to_string()));
    }
    match process_request(&request, out) {
        Ok(()) => Ok(false),
        Err(err) => {
            // Operation-level failures are reported as an explicit error frame;
            // framing violations above remain fatal.
            write_error(out, request.req_id, 0, &err);
            Ok(false)
        }
    }
}

pub fn run_loop(input: impl BufRead, out: &mut dyn Write) -> i32 {
    let mut reader = BoundedFrameReader::new(input);
    let mut handshaken = false;
    loop {
        let line = match reader.read_line() {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                write_error(out, 0, 0, &err);
                return 1;
            }
        };
        let frame = match std::str::from_utf8(&line) {
            Ok(_) => line,
            Err(_) => {
                write_error(
                    out,
                    0,
                    0,
                    &BridgeError::Protocol("协议帧不是合法 UTF-8".to_string()),
                );
                return 1;
            }
        };
        match process_line(&frame, &mut handshaken, out) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(err) => {
                write_error(out, 0, 0, &err);
                return 1;
            }
        }
    }
    // stdin closed without Shutdown: the parent died unexpectedly.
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

    fn run(input: &str) -> (i32, Vec<Frame>) {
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
    fn handshake_accepts_expected_protocol_version_and_shutdown() {
        let (code, responses) = run(&format!(
            "{{\"frame_version\":1,\"req_id\":1,\"seq\":0,\"is_final\":true,\"op\":\"handshake\",\"protocol_version\":\"{BRIDGE_PROTOCOL_VERSION}\"}}\n\
             {{\"frame_version\":1,\"req_id\":2,\"seq\":0,\"is_final\":true,\"op\":\"shutdown\"}}\n"
        ));
        assert_eq!(code, 0);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].op, "handshake_ack");
        assert_eq!(responses[0].get_bool("accepted"), Some(true));
        assert_eq!(responses[1].op, "shutdown_ack");
        assert_eq!(responses[1].req_id, 2);
    }

    #[test]
    fn wrong_protocol_version_is_rejected() {
        let (code, responses) = run(
            "{\"frame_version\":1,\"req_id\":1,\"seq\":0,\"is_final\":true,\"op\":\"handshake\",\"protocol_version\":\"av-mail-bridge/v0\"}\n",
        );
        assert_eq!(code, 1);
        assert_eq!(responses[0].op, "handshake_ack");
        assert_eq!(responses[0].get_bool("accepted"), Some(false));
    }

    #[test]
    fn wrong_frame_version_is_rejected_before_parsing_body() {
        let (code, responses) = run(
            "{\"frame_version\":2,\"req_id\":1,\"seq\":0,\"is_final\":true,\"op\":\"handshake\",\"protocol_version\":\"av-mail-bridge/v1\"}\n",
        );
        assert_eq!(code, 1);
        assert_eq!(responses[0].op, "error");
        assert_eq!(responses[0].get_str("code"), Some("protocol"));
    }

    #[test]
    fn credentials_are_rejected_before_handshake() {
        let (code, responses) = run(
            "{\"frame_version\":1,\"req_id\":1,\"seq\":0,\"is_final\":true,\"op\":\"sync_channel\",\"channel_id\":\"mch\",\"host\":\"imap.example.com\",\"port\":993,\"tls_mode\":\"implicit_tls\",\"username\":\"u\",\"password\":\"p\",\"folder\":\"INBOX\",\"last_uid\":0,\"max_messages\":10,\"is_proton_bridge\":false}\n",
        );
        assert_eq!(code, 1);
        assert!(matches!(
            responses[0].op.as_str(),
            "error" | "handshake_ack"
        ));
        let debug = format!("{:?}", responses[0]);
        assert!(!debug.contains("\"p\""));
    }

    #[test]
    fn oversized_stdin_frame_is_rejected_without_parsing() {
        let mut input = Vec::new();
        input.extend(std::iter::repeat(b'X').take(MAX_FRAME_BYTES + 1));
        input.push(b'\n');
        let mut out = Vec::new();
        let code = run_loop(Cursor::new(input), &mut out);
        assert_eq!(code, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("frame_too_large") || text.contains("上限"));
    }

    #[test]
    fn oversized_outgoing_frame_is_never_written() {
        let frame = Frame::stream(
            1,
            0,
            true,
            "remote_image",
            json!({"data_uri": "A".repeat(MAX_FRAME_BYTES)}),
        );
        assert!(matches!(
            serialize_frame(&frame),
            Err(BridgeError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn bounded_writer_rejects_at_limit_without_growing_buffer() {
        let mut writer = BoundedVecWriter::new(1024);
        writer.write_all(&vec![b'A'; 1024]).unwrap();
        let err = writer.write_all(b"B").unwrap_err();
        assert!(err.to_string().contains("frame_too_large"));
        assert_eq!(writer.buf.len(), 1024);
        assert!(writer.overflowed);
    }

    #[test]
    fn base64_decoder_roundtrips_rfc4648_vectors() {
        assert_eq!(decode_base64("").unwrap(), b"");
        assert_eq!(decode_base64("Zg==").unwrap(), b"f");
        assert_eq!(decode_base64("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_base64("Zm9vYmFy").unwrap(), b"foobar");
        assert!(decode_base64("!!!!").is_err());
    }

    #[test]
    fn oauth_endpoint_allowlist_is_exact() {
        assert_eq!(
            token_endpoint_for("gmail_oauth2"),
            Some("https://oauth2.googleapis.com/token")
        );
        assert_eq!(
            token_endpoint_for("outlook_oauth2"),
            Some("https://login.microsoftonline.com/common/oauth2/v2.0/token")
        );
        assert!(token_endpoint_for("evil").is_none());
    }
}
