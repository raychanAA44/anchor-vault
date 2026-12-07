//! 邮件入库管线：离线解析 → HTML 清洗 → 确定性提取 → 加盐冷块 → SQLCipher 事务入库。
//!
//! 三条不可妥协的红线：
//! 1. OTP 明文只在内存与加盐冷块中存在；入库前从 subject/from.name/summary 擦除；
//! 2. 所有标为 OTP 的原始 EML / 正文使用逐邮件加盐冷块，TTL 到期可独立擦除；
//! 3. 任何自动发现只写 `staging_proposals`，绝不直接写 `entities`。

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::core::crypto;
use crate::core::entities::{
    Actor, ColdBlobRef, EmailAttributes, EntityAttributes, ExtractedSummary, MailAttachment,
    MailEventClass, MailFrom, MailLinkStatus, MailMessage, PlatformAccountAttributes,
    PlatformAccountStatus, PlatformLoginMethod, RiskStatus, SecretKind, SecretRef, ServiceType,
};
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{
    CreateStagingProposalRequest, DiscoverUnmanagedMailRequest, DiscoverUnmanagedMailResponse,
    GetMailSanitizedBodyRequest, IpcError, MailBlockedResource, MailExtractedSignals,
    MailOtpBannerDto, MailSanitizedBodyResponse, StagingAction, StagingDiffSummary,
    StagingEntityItem, StagingPayload, StagingProposal, StagingSource, UnmanagedMailCandidate,
};
use crate::mail::bridge;
use crate::mail::extract::{self, ExtractedMail, OTP_MASK};
use crate::mail::parser::{parse_eml, ParsedEmail};
use crate::mail::sanitize::{sanitize_html_with_slots, SanitizedContent};

pub const OTP_TTL_MS: i64 = 10 * 60 * 1000;
const PREVIEW_MAX_CHARS: usize = 280;
const META_PREFIX: &str = "<!--av-meta:";
const META_SUFFIX: &str = "-->";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOtp {
    pub message_id: String,
    pub mailbox_entity_id: String,
    pub mailbox_address: String,
    pub from_address: String,
    pub from_name: Option<String>,
    pub cold_blob_id: String,
    pub received_at: i64,
    pub expires_at: i64,
}

impl PendingOtp {
    pub fn banner(&self, session_epoch: u64) -> MailOtpBannerDto {
        MailOtpBannerDto {
            session_epoch,
            message_id: self.message_id.clone(),
            mailbox_entity_id: self.mailbox_entity_id.clone(),
            mailbox_address: self.mailbox_address.clone(),
            from_address: self.from_address.clone(),
            from_name: self.from_name.clone(),
            masked_code: OTP_MASK.to_string(),
            cold_blob_id: self.cold_blob_id.clone(),
            received_at: self.received_at,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub message: MailMessage,
    pub blocked_resource_count: u32,
    pub has_otp: bool,
    pub duplicate: bool,
    pub pending_otp: Option<PendingOtp>,
}

#[derive(Debug, Clone)]
pub struct SyncIngestOutcome {
    pub channel_version: u64,
    pub fetched_count: u32,
    pub inserted_count: u32,
    pub uidvalidity_reset: bool,
    pub last_sync_at: i64,
    pub pending_otp: Option<PendingOtp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct MetaSignals {
    #[serde(default)]
    confirm_links_redacted: Vec<String>,
    #[serde(default)]
    ticket_numbers: Vec<String>,
    #[serde(default)]
    error_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    merchant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    amount_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detected_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MailMeta {
    #[serde(default)]
    blocked_items: Vec<MailBlockedResource>,
    #[serde(default)]
    signals: MetaSignals,
    #[serde(default)]
    plain_preview: String,
    #[serde(default)]
    sanitized_html_sha256: String,
    #[serde(default)]
    remote_image_slots: Vec<String>,
    #[serde(default)]
    remote_image_count: u32,
}

struct PreparedRow {
    message: MailMessage,
    channel_id: Option<String>,
    uidvalidity: Option<u32>,
    uid: Option<u32>,
    sanitized_html_ref_json: String,
    blocked_resource_count: u32,
}

fn new_mail_id() -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("mail_{}", crypto::hex_encode(&bytes)))
}

fn ensure_mailbox(db: &SqlCipherDb, mailbox_entity_id: &str) -> Result<EmailAttributes, IpcError> {
    let raw: Option<(String, String)> = db
        .conn()
        .query_row(
            "SELECT entity_type, attributes_json FROM entities WHERE id = ?1;",
            params![mailbox_entity_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let (entity_type, attributes_json) =
        raw.ok_or_else(|| IpcError::not_found(format!("邮箱实体不存在: {mailbox_entity_id}")))?;
    if entity_type != "email" {
        return Err(IpcError::invalid_argument("目标实体不是邮箱"));
    }
    match serde_json::from_str::<EntityAttributes>(&attributes_json)
        .map_err(|err| IpcError::storage(format!("邮箱属性损坏: {err}")))?
    {
        EntityAttributes::Email(email) => Ok(email),
        _ => Err(IpcError::invalid_argument("目标实体不是邮箱")),
    }
}

fn meta_comment(meta: &MailMeta) -> String {
    let bytes = serde_json::to_vec(meta).unwrap_or_default();
    format!(
        "{META_PREFIX}{}{META_SUFFIX}",
        bridge::base64_encode(&bytes)
    )
}

fn parse_meta(html: &str) -> (String, Option<MailMeta>) {
    let Some(start) = html.rfind(META_PREFIX) else {
        return (html.to_string(), None);
    };
    let Some(relative_end) = html[start..].find(META_SUFFIX) else {
        return (html.to_string(), None);
    };
    let encoded = &html[start + META_PREFIX.len()..start + relative_end];
    let meta = bridge::base64_decode(encoded)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<MailMeta>(bytes.as_slice()).ok());
    let mut clean = String::with_capacity(html.len());
    clean.push_str(&html[..start]);
    clean.push_str(&html[start + relative_end + META_SUFFIX.len()..]);
    (clean, meta)
}

fn redact_email(
    parsed: &ParsedEmail,
    extracted: &ExtractedMail,
) -> (String, Option<String>, String) {
    let candidates = extracted.otp_candidates.as_slice();
    (
        extract::redact_otp_digits_many(&parsed.subject, candidates),
        parsed
            .from_name
            .as_deref()
            .map(|name| extract::redact_otp_digits_many(name, candidates)),
        extract::redact_otp_digits_many(&extracted.summary_text, candidates),
    )
}

fn build_meta(
    sanitized: &SanitizedContent,
    extracted: &ExtractedMail,
    plain_preview: &str,
    sanitized_html_sha256: &str,
    remote_image_urls: &[String],
) -> MailMeta {
    MailMeta {
        blocked_items: sanitized.blocked_items.clone(),
        signals: MetaSignals {
            confirm_links_redacted: extracted.confirm_links_redacted.clone(),
            ticket_numbers: extracted.ticket_numbers.clone(),
            error_codes: extracted.error_codes.clone(),
            merchant: extracted.merchant.clone(),
            amount_minor: extracted.amount_minor,
            currency: extracted.currency.clone(),
            detected_domain: extracted.detected_domain.clone(),
        },
        plain_preview: plain_preview.chars().take(PREVIEW_MAX_CHARS).collect(),
        sanitized_html_sha256: sanitized_html_sha256.to_string(),
        remote_image_slots: remote_image_urls.to_vec(),
        remote_image_count: {
            let total_remote: u32 = sanitized
                .blocked_items
                .iter()
                .filter(|item| matches!(item.kind.as_str(), "remote_image" | "tracking_pixel"))
                .map(|item| item.count)
                .sum();
            total_remote.max(remote_image_urls.len().min(u32::MAX as usize) as u32)
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_message(
    cold: &ColdStore,
    mailbox_entity_id: &str,
    mailbox_address: &str,
    channel_id: Option<String>,
    folder: Option<String>,
    uidvalidity: Option<u32>,
    uid: Option<u32>,
    remote_uid: String,
    raw_eml: &[u8],
    store_raw: bool,
    now: i64,
) -> Result<(PreparedRow, Option<PendingOtp>), IpcError> {
    let parsed = parse_eml(raw_eml).map_err(IpcError::validation_failed)?;
    let (sanitized, remote_image_urls, _sanitized_html_sha256) =
        sanitize_html_with_slots(&parsed.text_html);
    let extracted = extract::extract(&parsed, &sanitized);
    let (subject, from_name, summary_text) = redact_email(&parsed, &extracted);
    let plain_preview = extract::redact_otp_digits_many(
        &sanitized.plain_text,
        extracted.otp_candidates.as_slice(),
    );
    let message_id = new_mail_id()?;

    let has_otp = extracted.otp_code.is_some();
    let (verification_ref, verification_expires_at, otp_blob_id) =
        match extracted.otp_code.as_deref() {
            Some(code) => {
                let (blob, _salt) = cold
                    .put_salted_otp(&message_id, code)
                    .map_err(IpcError::storage)?;
                (
                    Some(SecretRef {
                        kind: SecretKind::VerificationCode,
                        cold_blob_id: blob.blob_id.clone(),
                        hint: Some(OTP_MASK.to_string()),
                    }),
                    Some(parsed.received_at.saturating_add(OTP_TTL_MS)),
                    Some(blob.blob_id),
                )
            }
            None => (None, None, None),
        };

    // 「仅元数据」通道（cache_days == 0）只保留脱敏摘要、元数据与短期 OTP 冷块，
    // 原信 raw_eml / 正文 cold blob 一律不落盘。
    let (raw_ref, body_ref) = if store_raw {
        let raw_ref = if has_otp {
            cold.put_salted_bytes(&message_id, raw_eml)
                .map_err(IpcError::storage)?
        } else {
            cold.put(raw_eml, Some("message/rfc822"))
                .map_err(IpcError::storage)?
        };
        let body_ref = if has_otp {
            cold.put_salted_bytes(&message_id, parsed.text_plain.as_bytes())
                .map_err(IpcError::storage)?
        } else {
            cold.put(parsed.text_plain.as_bytes(), Some("text/plain"))
                .map_err(IpcError::storage)?
        };
        (Some(raw_ref), Some(body_ref))
    } else {
        (None, None)
    };
    let redacted_html = extract::redact_otp_digits_many(
        &sanitized.html,
        extracted.otp_candidates.as_slice(),
    );
    let sanitized_html_sha256 = crypto::sha256_hex(redacted_html.as_bytes());
    let meta = build_meta(
        &sanitized,
        &extracted,
        &plain_preview,
        &sanitized_html_sha256,
        &remote_image_urls,
    );
    let reading_copy = format!("{}{}", redacted_html, meta_comment(&meta));
    let sanitized_ref = cold
        .put(reading_copy.as_bytes(), Some("text/html; charset=utf-8"))
        .map_err(IpcError::storage)?;
    let sanitized_html_ref_json =
        serde_json::to_string(&sanitized_ref).map_err(|err| IpcError::storage(err.to_string()))?;

    let attachments = parsed
        .attachments
        .iter()
        .map(|attachment| {
            let blob = cold
                .put(&attachment.bytes, attachment.mime.as_deref())
                .map_err(IpcError::storage)?;
            Ok(MailAttachment {
                filename: attachment.filename.clone(),
                mime: attachment.mime.clone(),
                byte_len: blob.byte_len,
                cold_blob_id: blob.blob_id,
            })
        })
        .collect::<Result<Vec<_>, IpcError>>()?;

    let from = parsed.from_address.as_ref().map(|address| MailFrom {
        address: address.clone(),
        name: from_name.clone(),
    });
    let message = MailMessage {
        id: message_id.clone(),
        mailbox_entity_id: mailbox_entity_id.to_string(),
        remote_uid,
        folder,
        from,
        to_addresses: parsed.to_addresses.clone(),
        subject: subject.chars().take(512).collect(),
        received_at: parsed.received_at,
        event_class: extracted.event_class.clone(),
        extracted_summary: Some(ExtractedSummary {
            summary_text: Some(summary_text.chars().take(512).collect()),
            merchant: extracted.merchant.clone(),
            amount_minor: extracted.amount_minor,
            currency: extracted.currency.clone(),
            event_at: Some(parsed.received_at),
        }),
        verification_code_ref: verification_ref,
        verification_expires_at,
        raw_eml_ref: raw_ref,
        body_text_ref: body_ref,
        attachments,
        linked_platform_ids: Vec::new(),
        link_status: MailLinkStatus::Unmatched,
        risk_flags: sanitized.risk_flags.clone(),
        is_read: false,
        labels: Vec::new(),
        created_at: now,
    };

    let blocked_resource_count = sanitized.blocked_resource_count;
    let pending_otp = match otp_blob_id {
        Some(cold_blob_id) if verification_expires_at.unwrap_or(0) > now => Some(PendingOtp {
            message_id,
            mailbox_entity_id: mailbox_entity_id.to_string(),
            mailbox_address: mailbox_address.to_string(),
            from_address: parsed.from_address.clone().unwrap_or_default(),
            from_name,
            cold_blob_id,
            received_at: parsed.received_at,
            expires_at: verification_expires_at.unwrap_or(0),
        }),
        _ => None,
    };

    Ok((
        PreparedRow {
            message,
            channel_id,
            uidvalidity,
            uid,
            sanitized_html_ref_json,
            blocked_resource_count,
        },
        pending_otp,
    ))
}

fn json_text<T: Serialize>(value: &T) -> Result<String, IpcError> {
    serde_json::to_string(value).map_err(|err| IpcError::storage(err.to_string()))
}

fn enum_text<T: Serialize>(value: &T) -> Result<String, IpcError> {
    match serde_json::to_value(value).map_err(|err| IpcError::storage(err.to_string()))? {
        serde_json::Value::String(text) => Ok(text),
        other => Err(IpcError::storage(format!("枚举序列化异常: {other}"))),
    }
}

fn insert_prepared_row(conn: &rusqlite::Connection, row: &PreparedRow) -> Result<usize, IpcError> {
    let message = &row.message;
    let from_address = message.from.as_ref().map(|from| from.address.clone());
    let from_name = message.from.as_ref().and_then(|from| from.name.clone());
    let extracted_json = match &message.extracted_summary {
        Some(summary) => Some(json_text(summary)?),
        None => None,
    };
    let verification_json = match &message.verification_code_ref {
        Some(reference) => Some(json_text(reference)?),
        None => None,
    };
    let raw_ref_json = match &message.raw_eml_ref {
        Some(reference) => Some(json_text(reference)?),
        None => None,
    };
    let body_ref_json = match &message.body_text_ref {
        Some(reference) => Some(json_text(reference)?),
        None => None,
    };
    conn.execute(
        "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, \
         from_address, from_name, to_addresses_json, subject, received_at, event_class, \
         extracted_summary_json, verification_code_ref_json, verification_expires_at, \
         raw_eml_ref_json, body_text_ref_json, attachments_json, linked_platform_ids_json, \
         link_status, risk_flags_json, is_read, labels_json, created_at, channel_id, uidvalidity, \
         uid, sanitized_html_ref_json, blocked_resource_count, deleted_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
         ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, NULL) ON CONFLICT DO NOTHING;",
        params![
            message.id,
            message.mailbox_entity_id,
            message.remote_uid,
            message.folder,
            from_address,
            from_name,
            json_text(&message.to_addresses)?,
            message.subject,
            message.received_at,
            enum_text(&message.event_class)?,
            extracted_json,
            verification_json,
            message.verification_expires_at,
            raw_ref_json,
            body_ref_json,
            json_text(&message.attachments)?,
            json_text(&message.linked_platform_ids)?,
            enum_text(&message.link_status)?,
            json_text(&message.risk_flags)?,
            if message.is_read { 1 } else { 0 },
            json_text(&message.labels)?,
            message.created_at,
            row.channel_id,
            row.uidvalidity.map(|value| value as i64),
            row.uid.map(|value| value as i64),
            row.sanitized_html_ref_json,
            row.blocked_resource_count as i64,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))
}

fn duplicate_message(
    db: &SqlCipherDb,
    mailbox_entity_id: &str,
    remote_uid: &str,
) -> Result<Option<MailMessage>, IpcError> {
    let id: Option<String> = db
        .conn()
        .query_row(
            "SELECT id FROM mail_messages WHERE mailbox_entity_id = ?1 AND remote_uid = ?2;",
            params![mailbox_entity_id, remote_uid],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    match id {
        Some(id) => repo::get_mail_message(db, &id)
            .map(Some)
            .map_err(Into::into),
        None => Ok(None),
    }
}

pub fn ingest_eml(
    db: &SqlCipherDb,
    cold: &ColdStore,
    mailbox_entity_id: &str,
    channel_id: Option<&str>,
    raw_eml: &[u8],
    now: i64,
) -> Result<IngestOutcome, IpcError> {
    let mailbox = ensure_mailbox(db, mailbox_entity_id)?;
    let mut store_raw = true;
    if let Some(channel_id) = channel_id {
        let owner: Option<(String, i64)> = db
            .conn()
            .query_row(
                "SELECT mailbox_entity_id, cache_days FROM mail_channels WHERE id = ?1;",
                params![channel_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| IpcError::storage(err.to_string()))?;
        match owner {
            Some((owner, cache_days)) if owner == mailbox_entity_id => {
                store_raw = cache_days != 0;
            }
            Some(_) => return Err(IpcError::invalid_argument("channel_id 不属于目标邮箱实体")),
            None => return Err(IpcError::not_found("邮箱通道不存在")),
        }
    }
    let remote_uid = format!("eml:{}", crypto::sha256_hex(raw_eml));
    if let Some(message) = duplicate_message(db, mailbox_entity_id, &remote_uid)? {
        return Ok(IngestOutcome {
            has_otp: message.verification_code_ref.is_some(),
            duplicate: true,
            pending_otp: None,
            message,
            blocked_resource_count: 0,
        });
    }
    let (row, pending) = prepare_message(
        cold,
        mailbox_entity_id,
        &mailbox.address,
        channel_id.map(str::to_string),
        None,
        None,
        None,
        remote_uid,
        raw_eml,
        store_raw,
        now,
    )?;
    let blocked_resource_count = row.blocked_resource_count;
    let has_otp = pending.is_some();
    let changes = insert_prepared_row(db.conn(), &row)?;
    if changes == 0 {
        let message = duplicate_message(db, mailbox_entity_id, &row.message.remote_uid)?
            .ok_or_else(|| IpcError::storage("邮件重复但无法回读"))?;
        return Ok(IngestOutcome {
            has_otp: message.verification_code_ref.is_some(),
            duplicate: true,
            pending_otp: None,
            message,
            blocked_resource_count,
        });
    }
    Ok(IngestOutcome {
        message: row.message,
        blocked_resource_count,
        has_otp,
        duplicate: false,
        pending_otp: pending,
    })
}

fn collect_channel_blob_refs(
    conn: &rusqlite::Connection,
    channel_id: &str,
) -> Result<Vec<String>, IpcError> {
    let mut stmt = conn
        .prepare(
            "SELECT verification_code_ref_json, raw_eml_ref_json, body_text_ref_json \
             FROM mail_messages WHERE channel_id = ?1;",
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map(params![channel_id], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let mut blobs = Vec::new();
    for row in rows {
        let (otp, raw, body) = row.map_err(|err| IpcError::storage(err.to_string()))?;
        for value in [otp, raw, body].into_iter().flatten() {
            // OTP 用 SecretRef 形状（cold_blob_id），原信/正文用 ColdBlobRef（blob_id）。
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&value) {
                if let Some(blob_id) = value
                    .get("blob_id")
                    .or_else(|| value.get("cold_blob_id"))
                    .and_then(serde_json::Value::as_str)
                {
                    blobs.push(blob_id.to_string());
                }
            }
        }
    }
    Ok(blobs)
}

#[allow(clippy::too_many_arguments)]
pub fn sync_ingest(
    db: &SqlCipherDb,
    cold: &ColdStore,
    channel_id: &str,
    expected_channel_version: u64,
    mailbox_entity_id: &str,
    mailbox_address: &str,
    folder: &str,
    remote_uidvalidity: u32,
    uidvalidity_reset: bool,
    messages: &[(u32, Vec<u8>)],
    now: i64,
) -> Result<SyncIngestOutcome, IpcError> {
    let cache_days: i64 = db
        .conn()
        .query_row(
            "SELECT cache_days FROM mail_channels WHERE id = ?1;",
            params![channel_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?
        .ok_or_else(|| IpcError::not_found("邮箱通道不存在"))?;
    let store_raw = cache_days != 0;
    let mut prepared = Vec::with_capacity(messages.len());
    for (uid, raw) in messages {
        let (row, otp) = prepare_message(
            cold,
            mailbox_entity_id,
            mailbox_address,
            Some(channel_id.to_string()),
            Some(folder.to_string()),
            Some(remote_uidvalidity),
            Some(*uid),
            format!("uid:{remote_uidvalidity}:{uid}"),
            raw,
            store_raw,
            now,
        )?;
        prepared.push((row, otp));
    }

    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("开启邮件同步事务失败: {err}")))?;
    let (version, existing_last_uid): (i64, i64) = tx
        .query_row(
            "SELECT channel_version, last_uid FROM mail_channels WHERE id = ?1;",
            params![channel_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?
        .ok_or_else(|| IpcError::not_found("邮箱通道不存在"))?;
    if version.max(1) as u64 != expected_channel_version {
        return Err(IpcError::conflict(
            "同步期间邮箱通道已被修改，已放弃本次提交",
        ));
    }

    let mut blobs_to_delete = if uidvalidity_reset {
        let blobs = collect_channel_blob_refs(&tx, channel_id)?;
        tx.execute(
            "DELETE FROM mail_messages WHERE channel_id = ?1;",
            params![channel_id],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
        blobs
    } else {
        Vec::new()
    };

    let mut inserted = 0u32;
    let mut pending: Vec<PendingOtp> = Vec::new();
    for (row, otp) in &prepared {
        let changes = insert_prepared_row(&tx, row)? as u32;
        inserted = inserted.saturating_add(changes);
        if changes > 0 {
            if let Some(otp) = otp {
                pending.push(otp.clone());
            }
        }
    }
    let max_uid = messages.iter().map(|(uid, _)| *uid).max().unwrap_or(0) as i64;
    let last_uid = if uidvalidity_reset {
        max_uid
    } else {
        existing_last_uid.max(max_uid)
    };
    let changes = tx
        .execute(
            "UPDATE mail_channels SET uidvalidity = ?1, last_uid = ?2, sync_status = 'ok', \
             last_sync_at = ?3, last_error = NULL, channel_version = channel_version + 1, \
             updated_at = ?3 WHERE id = ?4 AND channel_version = ?5;",
            params![
                remote_uidvalidity as i64,
                last_uid,
                now,
                channel_id,
                expected_channel_version as i64,
            ],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    if changes == 0 {
        return Err(IpcError::conflict("同步提交时邮箱通道版本已变化，已回滚"));
    }
    tx.commit()
        .map_err(|err| IpcError::storage(format!("提交邮件同步事务失败: {err}")))?;

    blobs_to_delete.sort_unstable();
    blobs_to_delete.dedup();
    for blob_id in blobs_to_delete {
        let _ = cold.delete_blob(&blob_id);
    }

    let pending_otp = pending
        .into_iter()
        .filter(|otp| otp.expires_at > now)
        .max_by_key(|otp| otp.received_at);
    Ok(SyncIngestOutcome {
        channel_version: expected_channel_version.saturating_add(1),
        fetched_count: messages.len() as u32,
        inserted_count: inserted,
        uidvalidity_reset,
        last_sync_at: now,
        pending_otp,
    })
}

pub fn mark_channel_error(
    db: &SqlCipherDb,
    channel_id: &str,
    expected_channel_version: u64,
    message: &str,
    now: i64,
) -> Result<(), IpcError> {
    let error = message.chars().take(512).collect::<String>();
    let changes = db
        .conn()
        .execute(
            "UPDATE mail_channels SET sync_status = 'error', last_error = ?1, \
             channel_version = channel_version + 1, updated_at = ?2 \
             WHERE id = ?3 AND channel_version = ?4;",
            params![error, now, channel_id, expected_channel_version as i64],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    if changes == 0 {
        return Err(IpcError::conflict(
            "同步失败回写时通道版本已变化，已拒绝旧代次错误覆盖",
        ));
    }
    Ok(())
}

const MAIL_OTP_REDACTION_META_KEY: &str = "mail_otp_redaction_v2";

/// 解锁时对存量 `mail_messages` 做一次幂等全量 OTP 脱敏修复并重建 FTS5。
///
/// 旧版本只擦除首个候选码，主题/摘要/发件人/阅读副本可能残留第二枚验证码；
/// 本函数以 OTP 冷块中的真实码 + 文本候选扫描为并集，统一擦除后重建索引。
pub fn repair_legacy_mail_redaction(
    db: &SqlCipherDb,
    cold: &ColdStore,
) -> Result<u32, IpcError> {
    let completed: Option<String> = db
        .conn()
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![MAIL_OTP_REDACTION_META_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    if completed.as_deref() == Some("1") {
        return Ok(0);
    }

    let rows: Vec<(
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = {
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, subject, from_name, extracted_summary_json, \
                        verification_code_ref_json, sanitized_html_ref_json \
                 FROM mail_messages;",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|err| IpcError::storage(err.to_string()))?;
        mapped
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| IpcError::storage(err.to_string()))?
    };

    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let mut repaired = 0u32;
    let mut obsolete_blobs = Vec::new();
    for (message_id, subject, from_name, summary_json, verification_json, sanitized_json) in rows {
        let mut candidates: Vec<String> = Vec::new();
        if let Some(blob_id) = verification_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|value| {
                value
                    .get("cold_blob_id")
                    .or_else(|| value.get("blob_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
        {
            if let Ok(Some(code)) = cold.open_salted_otp(&blob_id, &message_id) {
                candidates.push(code.to_string());
            }
        }
        let summary_text = summary_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|value| {
                value
                    .get("summary_text")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        for candidate in extract::extract_otp_candidates(
            &format!("{subject}\n{summary_text}"),
            &summary_text,
        ) {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }

        let mut sanitized_replacement: Option<(String, String)> = None;
        if let Some(reference) = sanitized_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<ColdBlobRef>(raw).ok())
        {
            if let Ok(bytes) = cold.get(&reference.blob_id) {
                if let Ok(text) = String::from_utf8(bytes) {
                    for candidate in extract::extract_otp_candidates("", &text) {
                        if !candidates.contains(&candidate) {
                            candidates.push(candidate);
                        }
                    }
                    let redacted = extract::redact_otp_digits_many(&text, &candidates);
                    if redacted != text {
                        let new_ref = cold
                            .put(redacted.as_bytes(), Some("text/html; charset=utf-8"))
                            .map_err(IpcError::storage)?;
                        let json = serde_json::to_string(&new_ref)
                            .map_err(|err| IpcError::storage(err.to_string()))?;
                        sanitized_replacement = Some((json, reference.blob_id.clone()));
                    }
                }
            }
        }

        let new_subject = extract::redact_otp_digits_many(&subject, &candidates);
        let new_from_name = from_name
            .as_deref()
            .map(|name| extract::redact_otp_digits_many(name, &candidates));
        let previous_summary_json = summary_json.clone();
        let new_summary_json = summary_json.map(|raw| {
            let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                return raw;
            };
            if let Some(text) = value
                .get("summary_text")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
            {
                let redacted = extract::redact_otp_digits_many(&text, &candidates);
                value["summary_text"] = serde_json::Value::String(redacted);
                value.to_string()
            } else {
                raw
            }
        });

        let changed = new_subject != subject
            || new_from_name != from_name
            || new_summary_json != previous_summary_json
            || sanitized_replacement.is_some();
        if !changed {
            continue;
        }
        tx.execute(
            "UPDATE mail_messages SET subject = ?2, from_name = ?3, \
             extracted_summary_json = ?4, \
             sanitized_html_ref_json = COALESCE(?5, sanitized_html_ref_json) \
             WHERE id = ?1;",
            params![
                message_id,
                new_subject,
                new_from_name,
                new_summary_json,
                sanitized_replacement
                    .as_ref()
                    .map(|(json, _)| json.as_str())
            ],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
        if let Some((_, old_blob_id)) = sanitized_replacement {
            obsolete_blobs.push(old_blob_id);
        }
        repaired = repaired.saturating_add(1);
    }

    // 显式重建 FTS：不依赖触发器的逐行副作用，确保存量脱敏与搜索完全一致。
    tx.execute_batch(
        "DELETE FROM mail_messages_fts; \
         INSERT INTO mail_messages_fts (rowid, subject, from_address, from_name, summary_text) \
         SELECT rowid, subject, COALESCE(from_address, ''), COALESCE(from_name, ''), \
                COALESCE(CASE WHEN json_valid(extracted_summary_json) \
                              THEN json_extract(extracted_summary_json, '$.summary_text') \
                              ELSE NULL END, '') \
         FROM mail_messages WHERE deleted_at IS NULL;",
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    tx.execute(
        "INSERT INTO _meta (key, value) VALUES (?1, '1') \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        params![MAIL_OTP_REDACTION_META_KEY],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    tx.commit()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    for old_blob_id in obsolete_blobs {
        cold.delete_blob(&old_blob_id)
            .map_err(IpcError::storage)?;
    }
    Ok(repaired)
}

pub fn get_sanitized_body(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &GetMailSanitizedBodyRequest,
    now: i64,
) -> Result<MailSanitizedBodyResponse, IpcError> {
    let stored = repo::get_mail_message_stored(db, &request.message_id)?;
    if stored.deleted_at.is_some() {
        return Err(IpcError::not_found("邮件已删除"));
    }
    let reference = stored
        .sanitized_html_ref
        .ok_or_else(|| IpcError::not_found("邮件缺少净化阅读副本"))?;
    let bytes = cold.get(&reference.blob_id).map_err(IpcError::storage)?;
    let html = String::from_utf8(bytes).map_err(|_| IpcError::storage("净化阅读副本不是 UTF-8"))?;
    let (sanitized_html, meta) = parse_meta(&html);
    let meta = meta.unwrap_or_else(|| MailMeta {
        blocked_items: Vec::new(),
        signals: MetaSignals::default(),
        plain_preview: String::new(),
        sanitized_html_sha256: String::new(),
        remote_image_slots: Vec::new(),
        remote_image_count: 0,
    });
    let message = &stored.message;
    let otp_active = message.verification_code_ref.is_some()
        && message
            .verification_expires_at
            .map(|expires| expires > now)
            .unwrap_or(false);
    let otp_blob_id = message
        .verification_code_ref
        .as_ref()
        .map(|reference| reference.cold_blob_id.clone());
    let sanitized_html_sha256 = if meta.sanitized_html_sha256.len() == 64 {
        meta.sanitized_html_sha256.clone()
    } else {
        crypto::sha256_hex(sanitized_html.as_bytes())
    };
    let remote_image_count = if meta.remote_image_count > 0 {
        meta.remote_image_count
    } else {
        meta.remote_image_slots.len().min(u32::MAX as usize) as u32
    };
    Ok(MailSanitizedBodyResponse {
        message_id: message.id.clone(),
        sanitized_html,
        plain_preview: meta.plain_preview,
        blocked_resource_count: stored.blocked_resource_count,
        blocked_items: meta.blocked_items,
        sanitized_html_sha256,
        remote_image_count,
        extracted_signals: MailExtractedSignals {
            otp_present: message.verification_code_ref.is_some(),
            otp_blob_id,
            otp_expires_at: message.verification_expires_at,
            otp_masked_hint: otp_active.then(|| OTP_MASK.to_string()),
            confirm_links_redacted: meta.signals.confirm_links_redacted,
            ticket_numbers: meta.signals.ticket_numbers,
            error_codes: meta.signals.error_codes,
            merchant: meta.signals.merchant.or_else(|| {
                message
                    .extracted_summary
                    .as_ref()
                    .and_then(|s| s.merchant.clone())
            }),
            amount_minor: meta.signals.amount_minor.or_else(|| {
                message
                    .extracted_summary
                    .as_ref()
                    .and_then(|s| s.amount_minor)
            }),
            currency: meta.signals.currency.or_else(|| {
                message
                    .extracted_summary
                    .as_ref()
                    .and_then(|s| s.currency.clone())
            }),
            detected_domain: meta.signals.detected_domain.or_else(|| {
                message
                    .from
                    .as_ref()
                    .and_then(|from| from.address.rsplit_once('@'))
                    .map(|(_, domain)| domain.to_string())
            }),
        },
    })
}

pub struct RemoteImagePlan {
    pub channel_id: Option<String>,
    pub sanitized_html_sha256: String,
    pub slots: Vec<(u32, String)>,
}

/// Extract only slot-indexed `https://` URLs from the encrypted sanitized body.
/// Arbitrary caller-supplied URLs are never accepted.
pub fn remote_image_plan(
    db: &SqlCipherDb,
    cold: &ColdStore,
    message_id: &str,
    expected_sanitized_html_sha256: Option<&str>,
) -> Result<RemoteImagePlan, IpcError> {
    let stored = repo::get_mail_message_stored(db, message_id)?;
    if stored.deleted_at.is_some() {
        return Err(IpcError::not_found("邮件已删除"));
    }
    let reference = stored
        .sanitized_html_ref
        .ok_or_else(|| IpcError::not_found("邮件缺少净化阅读副本"))?;
    let bytes = cold.get(&reference.blob_id).map_err(IpcError::storage)?;
    let html = String::from_utf8(bytes).map_err(|_| IpcError::storage("净化阅读副本不是 UTF-8"))?;
    let (clean_html, meta) = parse_meta(&html);
    let meta = meta.ok_or_else(|| IpcError::not_found("净化阅读副本缺少图片元数据"))?;
    let sanitized_html_sha256 = if meta.sanitized_html_sha256.len() == 64 {
        meta.sanitized_html_sha256
    } else {
        crypto::sha256_hex(clean_html.as_bytes())
    };
    if let Some(expected) = expected_sanitized_html_sha256 {
        let expected = expected.trim().to_ascii_lowercase();
        if expected != sanitized_html_sha256 {
            return Err(IpcError::conflict(
                "净化阅读副本已变化，请重新打开邮件后再拉取远程图片",
            ));
        }
    }
    let slots = meta
        .remote_image_slots
        .into_iter()
        .enumerate()
        .take(20)
        .map(|(index, url)| (index as u32, url))
        .collect();
    Ok(RemoteImagePlan {
        channel_id: stored.channel_id,
        sanitized_html_sha256,
        slots,
    })
}

pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<zeroize::Zeroizing<String>>,
    pub password: Option<zeroize::Zeroizing<String>>,
}

pub fn proxy_config(
    db: &SqlCipherDb,
    cold: &ColdStore,
    proxy_id: &str,
) -> Result<ProxyConfig, IpcError> {
    use crate::core::entities::{ProxyNodeAttributes, ProxyProtocol};
    let raw: Option<String> = db
        .conn()
        .query_row(
            "SELECT attributes_json FROM entities \
             WHERE id = ?1 AND entity_type = 'proxy_node' AND archived_at IS NULL;",
            params![proxy_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let raw = raw.ok_or_else(|| IpcError::not_found("代理节点不存在"))?;
    let attributes = match serde_json::from_str::<EntityAttributes>(&raw)
        .map_err(|err| IpcError::storage(format!("代理节点属性损坏: {err}")))?
    {
        EntityAttributes::ProxyNode(proxy) => proxy,
        _ => return Err(IpcError::invalid_argument("目标实体不是代理节点")),
    };
    let ProxyNodeAttributes {
        host,
        port,
        protocol,
        username_ref,
        password_ref,
        ..
    } = attributes;
    if protocol != ProxyProtocol::Socks5 {
        return Err(IpcError::validation_failed(
            "邮箱通道仅支持 SOCKS5 代理节点",
        ));
    }
    let host = host
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| IpcError::validation_failed("代理节点缺少 host"))?;
    let port = port.ok_or_else(|| IpcError::validation_failed("代理节点缺少端口"))?;
    let username = read_cold_secret(cold, username_ref.as_ref())?;
    let password = read_cold_secret(cold, password_ref.as_ref())?;
    Ok(ProxyConfig {
        host,
        port,
        username,
        password,
    })
}

fn read_cold_secret(
    cold: &ColdStore,
    reference: Option<&SecretRef>,
) -> Result<Option<zeroize::Zeroizing<String>>, IpcError> {
    let Some(reference) = reference else {
        return Ok(None);
    };
    let bytes = cold
        .get(&reference.cold_blob_id)
        .map_err(IpcError::storage)?;
    let text = String::from_utf8(bytes).map_err(|_| IpcError::storage("代理凭据不是 UTF-8"))?;
    Ok(Some(zeroize::Zeroizing::new(text)))
}

pub struct OtpCopyOutcome {
    pub plaintext: zeroize::Zeroizing<String>,
    pub mailbox_entity_id: String,
    pub message_id: String,
    pub channel_version: Option<u64>,
}

/// 校验 OTP 冷块可复制性：被 mail_messages 引用、未删除、未过期、msg_id 匹配。
///
/// 返回 `Ok(None)` 表示该冷块不是 OTP（走普通隐私复制路径）。
pub fn authorize_otp_copy(
    db: &SqlCipherDb,
    cold: &ColdStore,
    cold_blob_id: &str,
    now: i64,
) -> Result<Option<OtpCopyOutcome>, IpcError> {
    let referenced = repo::cold_blob_is_mail_otp(db, cold_blob_id)?;
    match cold.open_salted_otp_value(cold_blob_id) {
        Ok(Some(_)) => {}
        Ok(None) if !referenced => return Ok(None),
        Ok(None) => {
            return Err(IpcError::new(
                crate::ipc::IpcErrorCode::Forbidden,
                "OTP 冷块结构非法，禁止复制",
            ))
        }
        Err(_) if referenced => {
            return Err(IpcError::new(
                crate::ipc::IpcErrorCode::Forbidden,
                "OTP 冷块已擦除或损坏，禁止复制",
            ))
        }
        Err(err) => return Err(IpcError::storage(err)),
    }
    let row: Option<(
        String,
        String,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<i64>,
        String,
    )> = db
        .conn()
        .query_row(
            "SELECT m.id, m.mailbox_entity_id, m.deleted_at, m.verification_expires_at, \
                    m.channel_id, c.channel_version, m.remote_uid \
             FROM mail_messages m \
             LEFT JOIN mail_channels c ON c.id = m.channel_id \
             WHERE json_extract(m.verification_code_ref_json, '$.cold_blob_id') = ?1;",
            params![cold_blob_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let (
        message_id,
        mailbox_entity_id,
        deleted_at,
        expires_at,
        channel_id,
        channel_version,
        remote_uid,
    ) = row.ok_or_else(|| {
        IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "OTP 冷块未被任何邮件引用（疑似伪造）",
        )
    })?;
    if deleted_at.is_some() {
        return Err(IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "邮件已删除，禁止复制验证码",
        ));
    }
    if channel_id.is_some() && channel_version.is_none() {
        return Err(IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "邮件通道已删除或版本失效，禁止复制验证码",
        ));
    }
    if channel_id.is_none() && remote_uid.starts_with("uid:") {
        return Err(IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "邮件通道已删除（ON DELETE SET NULL），禁止复制验证码",
        ));
    }
    if expires_at.unwrap_or(0) <= now {
        return Err(IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "验证码已过期，禁止复制",
        ));
    }
    let code = cold
        .open_salted_otp(cold_blob_id, &message_id)
        .map_err(|_| {
            IpcError::new(
                crate::ipc::IpcErrorCode::Forbidden,
                "OTP 冷块校验失败（msg_id 不匹配或已损坏）",
            )
        })?
        .ok_or_else(|| {
            IpcError::new(
                crate::ipc::IpcErrorCode::Forbidden,
                "OTP 冷块结构非法，禁止复制",
            )
        })?;
    Ok(Some(OtpCopyOutcome {
        plaintext: code,
        mailbox_entity_id,
        message_id,
        channel_version: channel_version.map(|value| value.max(1) as u64),
    }))
}

pub fn active_otp_banner(
    db: &SqlCipherDb,
    cold: &ColdStore,
    mailbox_entity_id: Option<&str>,
    session_epoch: u64,
    now: i64,
) -> Result<Option<MailOtpBannerDto>, IpcError> {
    repo::purge_expired_otp(db, cold, mailbox_entity_id, now)?;
    let row = repo::get_active_mail_otp(db, mailbox_entity_id, now)?;
    Ok(row.map(|row| MailOtpBannerDto {
        session_epoch,
        message_id: row.message_id,
        mailbox_entity_id: row.mailbox_entity_id,
        mailbox_address: row.mailbox_address,
        from_address: row.from_address.unwrap_or_default(),
        from_name: row.from_name,
        masked_code: OTP_MASK.to_string(),
        cold_blob_id: row.cold_blob_id,
        received_at: row.received_at,
        expires_at: row.expires_at,
    }))
}

fn free_mail_domains() -> &'static [&'static str] {
    &[
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "qq.com",
        "163.com",
        "126.com",
    ]
}

fn domain_of(address: Option<&str>) -> Option<String> {
    address
        .and_then(|value| value.rsplit_once('@'))
        .map(|(_, domain)| domain.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())
}

fn account_is_managed(conn: &rusqlite::Connection, domain: &str) -> Result<bool, IpcError> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entities \
             WHERE entity_type IN ('platform_account', 'cloud_account') AND ( \
               lower(display_name) LIKE '%' || ?1 || '%' \
               OR lower(replace(display_name, ' ', '')) LIKE '%' || ?1 || '%' \
               OR lower(COALESCE(json_extract(attributes_json, '$.platform_name'), '')) LIKE '%' || ?1 || '%' \
               OR lower(replace(COALESCE(json_extract(attributes_json, '$.platform_name'), ''), ' ', '')) LIKE '%' || ?1 || '%' \
               OR lower(COALESCE(json_extract(attributes_json, '$.console_url'), '')) LIKE '%' || ?1 || '%' \
             ));",
            params![domain],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(exists != 0)
}

fn proposal_exists(conn: &rusqlite::Connection, marker: &str) -> Result<bool, IpcError> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM staging_proposals WHERE status = 'pending' \
             AND instr(diff_summary_json, ?1) > 0);",
            params![marker],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(exists != 0)
}

fn suggestion_name(from_name: Option<&str>, domain: &str) -> String {
    if let Some(name) = from_name.map(str::trim).filter(|name| !name.is_empty()) {
        return name.chars().take(128).collect();
    }
    let brand = domain
        .split('.')
        .next()
        .unwrap_or(domain)
        .trim_matches(|ch: char| !ch.is_alphanumeric());
    let mut chars = brand.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => domain.to_string(),
    }
}

fn proposal_for_domain(
    db: &SqlCipherDb,
    cold: &ColdStore,
    candidate: &UnmanagedMailCandidate,
) -> Result<StagingProposal, IpcError> {
    let attributes = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
        platform_name: candidate.suggested_platform_name.clone(),
        service_type: ServiceType::Subscriptions,
        login_url: Some(format!("https://{}", candidate.detected_domain)),
        login_method: Some(PlatformLoginMethod::Password),
        primary_email_id: Some(candidate.mailbox_entity_id.clone()),
        handle: None,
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
        notes: Some(format!("由邮件中枢发现：{}", candidate.message_id)),
    });
    let item = StagingEntityItem {
        item_id: format!("mail_{}", candidate.message_id),
        action: StagingAction::Create,
        target_entity_id: None,
        expected_target_revision: None,
        entity_type: crate::core::entities::EntityType::PlatformAccount,
        display_name: Some(candidate.suggested_platform_name.clone()),
        region_code: None,
        group_ids: Vec::new(),
        status: Some(RiskStatus::Normal),
        tags: Vec::new(),
        attributes: Some(attributes),
        field_patches: Vec::new(),
        cold_blob_refs: Vec::new(),
    };
    staging::create_staging_proposal(
        db,
        cold,
        &CreateStagingProposalRequest {
            source: StagingSource::Imap,
            actor: Actor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: vec![item],
                edge_items: Vec::new(),
                note: Some(format!(
                    "发现未管理账号 {}（邮件 {}）",
                    candidate.detected_domain, candidate.message_id
                )),
            },
            diff_summary: Some(StagingDiffSummary {
                total_items: 1,
                entity_creates: Some(1),
                entity_updates: None,
                entity_merges: None,
                entity_archives: None,
                edge_changes: None,
                changed_fields: Vec::new(),
                cold_blob_pointer_count: None,
                summary_text: Some(format!(
                    "mail:{} {}",
                    candidate.message_id, candidate.detected_domain
                )),
                warnings: Vec::new(),
                sync_conflict: None,
            }),
        },
    )
}

pub fn discover_unmanaged(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &DiscoverUnmanagedMailRequest,
) -> Result<DiscoverUnmanagedMailResponse, IpcError> {
    let conn = db.conn();
    let mut sql = String::from(
        "SELECT m.id, m.mailbox_entity_id, m.event_class, m.from_address, m.from_name, \
         m.subject, m.extracted_summary_json FROM mail_messages m \
         WHERE m.deleted_at IS NULL AND m.event_class IN \
         ('billing_receipt', 'account_notice', 'appeal_update', 'security_alert')",
    );
    if request.mailbox_entity_id.is_some() {
        sql.push_str(" AND m.mailbox_entity_id = ?1");
    }
    sql.push_str(" ORDER BY m.received_at DESC LIMIT 500;");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let rows: Vec<(
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
    )> = if let Some(mailbox) = &request.mailbox_entity_id {
        stmt.query_map(params![mailbox], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .map_err(|err| IpcError::storage(err.to_string()))?
        .collect::<rusqlite::Result<Vec<_>>>()
    } else {
        stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .map_err(|err| IpcError::storage(err.to_string()))?
        .collect::<rusqlite::Result<Vec<_>>>()
    }
    .map_err(|err| IpcError::storage(err.to_string()))?;

    let mut candidates = Vec::new();
    let mut created_proposals = Vec::new();
    for (
        message_id,
        mailbox_entity_id,
        event_class,
        from_address,
        from_name,
        subject,
        summary_json,
    ) in rows
    {
        let Some(domain) = domain_of(from_address.as_deref()) else {
            continue;
        };
        if free_mail_domains().contains(&domain.as_str()) {
            continue;
        }
        let domain_root = domain
            .split('.')
            .rev()
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(".");
        let brand = domain_root.split('.').next().unwrap_or(&domain_root);
        if account_is_managed(conn, &domain)?
            || account_is_managed(conn, &domain_root)?
            || account_is_managed(conn, brand)?
        {
            continue;
        }
        let event_class: MailEventClass =
            serde_json::from_value(serde_json::Value::String(event_class))
                .map_err(|err| IpcError::storage(err.to_string()))?;
        let summary: Option<ExtractedSummary> = summary_json
            .as_deref()
            .and_then(|value| serde_json::from_str(value).ok());
        let marker = format!("mail:{message_id}");
        let mut already_staged = proposal_exists(conn, &marker)?;
        let candidate = UnmanagedMailCandidate {
            message_id: message_id.clone(),
            mailbox_entity_id: mailbox_entity_id.clone(),
            detected_domain: domain.clone(),
            suggested_platform_name: suggestion_name(from_name.as_deref(), &domain),
            event_class: event_class.clone(),
            merchant: summary.as_ref().and_then(|s| s.merchant.clone()),
            amount_minor: summary.as_ref().and_then(|s| s.amount_minor),
            currency: summary.as_ref().and_then(|s| s.currency.clone()),
            summary_text: summary
                .as_ref()
                .and_then(|s| s.summary_text.clone())
                .or(Some(subject)),
            already_staged,
        };
        if request.create_proposals && !already_staged {
            let proposal = proposal_for_domain(db, cold, &candidate)?;
            created_proposals.push(proposal);
            already_staged = true;
        }
        candidates.push(UnmanagedMailCandidate {
            already_staged,
            ..candidate
        });
    }
    let _ = cold;
    Ok(DiscoverUnmanagedMailResponse {
        candidates,
        created_proposals,
    })
}
