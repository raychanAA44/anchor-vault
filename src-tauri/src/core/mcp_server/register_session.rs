//! Wave R4-9 · 自动化注册与补档事务机（`session.register` 四阶段闭环）。
//!
//! 生命周期：
//! 1. `prepare`：生成 24 位全新专属强密码，写入加密冷库并预占 `PlatformAccount` 草稿实体（防中断丢失）；高敏字段（银行卡/手机号/证件）强制标注 `requires_human_handover: true`；
//! 2. `wait_otp`：仅匹配会话启动后（`received_at >= started_at_ms`）且发件域匹配 `platform_domain` 的 `mail_messages`，仅提取 6 位 OTP 或单条 HTTPS 验证链接，严禁暴露整封邮件正文，单次提取或超时即焚毁；
//! 3. `backfill`：加密回填返回账号 ID、TOTP 种子、恢复码、API Key 与到期日，提交 `StagingSource::Mcp` 提案并挂接邮箱依赖边（`RegisteredWith`），随即销毁并零化会话；
//! 4. `abort`：标记草稿实体为 `register_aborted` 并立即销毁零化会话。

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::entities::{
    Actor, ChangeSource, ColdBlobRef, EdgeRelation, EntityAttributes, EntityType,
    PlatformAccountAttributes, RiskStatus, SecretKind, SecretRef, ServiceType,
};
use crate::core::mcp_server::http_proxy;
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{
    AllowedMetadataFieldPath, ColdBlobPointerField, CreateStagingProposalRequest, IpcError,
    IpcErrorCode, MetadataPatchValue, StagingAction, StagingColdBlobSlot, StagingEdgeItem,
    StagingEntityItem, StagingFieldPatch, StagingFieldPatchOp, StagingPayload, StagingSource,
    UpsertEntityRequest,
};

const DEFAULT_REGISTER_TTL_SECS: u64 = 600;
const MIN_REGISTER_TTL_SECS: u64 = 60;
const MAX_REGISTER_TTL_SECS: u64 = 1800;
const MAX_ACTIVE_REGISTER_SESSIONS: usize = 16;

#[derive(Debug)]
struct RegisterSession {
    #[allow(dead_code)]
    session_id: String,
    client_id: String,
    platform_name: String,
    platform_domain: String,
    reserved_entity_id: String,
    email_entity_id: Option<String>,
    #[allow(dead_code)]
    generated_password: Zeroizing<String>,
    started_at_ms: i64,
    expires_at_ms: i64,
    otp_consumed: bool,
}

pub struct RegisterPrepareInput<'a> {
    pub client_id: &'a str,
    pub platform_name: &'a str,
    pub platform_domain: &'a str,
    pub email_entity_id: Option<&'a str>,
    pub ttl_secs: Option<u64>,
    pub now_ms: i64,
}

pub struct RegisterBackfillInput<'a> {
    pub client_id: &'a str,
    pub session_id: &'a str,
    pub account_handle: Option<&'a str>,
    pub totp_secret: Option<&'a str>,
    pub recovery_codes: Option<&'a str>,
    pub api_key: Option<&'a str>,
    pub expires_at: Option<&'a str>,
    pub notes: Option<&'a str>,
}

pub struct RegisterSessionStore {
    sessions: Mutex<HashMap<String, RegisterSession>>,
}

impl Default for RegisterSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RegisterSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn active_count(&self, now_ms: i64) -> u32 {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, s| s.expires_at_ms >= now_ms);
        guard.len() as u32
    }

    pub fn clear_all(&self) -> u32 {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = guard.len() as u32;
        guard.clear();
        count
    }

    pub fn revoke_for_client(&self, client_id: &str) -> u32 {
        let id = client_id.trim();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|_, s| s.client_id != id);
        before.saturating_sub(guard.len()) as u32
    }

    /// 阶段 1：`prepare` — 生成全新专属强密码并预占加密草稿实体（防中断丢密）。
    pub fn prepare(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        input: RegisterPrepareInput<'_>,
    ) -> Result<Value, IpcError> {
        let platform_name = input.platform_name.trim();
        if platform_name.is_empty() || platform_name.len() > 96 {
            return Err(IpcError::invalid_argument("platform_name 长度须为 1..=96"));
        }
        let domain = http_proxy::normalize_host_from_url_or_domain(input.platform_domain)
            .ok_or_else(|| IpcError::invalid_argument("platform_domain 格式非法"))?;

        let mut email_address: Option<String> = None;
        let mut clean_email_id: Option<String> = None;
        if let Some(raw_eid) = input.email_entity_id.map(str::trim).filter(|s| !s.is_empty()) {
            let detail = repo::get_entity(db, raw_eid)?;
            if detail.entity.entity_type != EntityType::Email {
                return Err(IpcError::invalid_argument(
                    "email_entity_id 必须指向邮箱实体",
                ));
            }
            if let EntityAttributes::Email(ref mail_attr) = detail.entity.attributes {
                email_address = Some(mail_attr.address.clone());
            }
            clean_email_id = Some(raw_eid.to_string());
        }

        let password = generate_exclusive_password(24)?;
        let pw_blob = cold
            .put(password.as_bytes(), Some("text/plain"))
            .map_err(|e| IpcError::storage(format!("写入注册预占密码冷库失败: {e}")))?;

        let upsert_req = UpsertEntityRequest {
            id: None,
            display_name: format!("{platform_name} (Register Draft)"),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: vec![
                "register_reserved".to_string(),
                "draft".to_string(),
                "mcp_register".to_string(),
            ],
            attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: platform_name.to_string(),
                service_type: ServiceType::SocialCustom,
                login_url: Some(format!("https://{domain}")),
                login_method: None,
                primary_email_id: clean_email_id.clone(),
                handle: None,
                password_ref: Some(SecretRef {
                    kind: SecretKind::Password,
                    cold_blob_id: pw_blob.blob_id,
                    hint: Some("mcp_register_reserved".to_string()),
                }),
                password_hint: Some("generated_by_session_register".to_string()),
                totp_secret_ref: None,
                backup_codes_ref: None,
                security_questions: Vec::new(),
                registration_identity_id: None,
                registration_address_snapshot: None,
                registration_postal_code: None,
                registration_ip_snapshot_id: None,
                registered_at: Some(input.now_ms),
                container_id: None,
                status: None,
                subscription: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: Some(format!(
                    "Reserved via session.register for domain={domain} at {}",
                    input.now_ms
                )),
            }),
            change_source: Some(ChangeSource::AiProposal),
            note: Some("session.register prepare crash-safe draft".to_string()),
        };

        let entity = repo::upsert_entity(db, cold, &upsert_req)?;
        let session_id = generate_session_id()?;
        let ttl_secs = input
            .ttl_secs
            .unwrap_or(DEFAULT_REGISTER_TTL_SECS)
            .clamp(MIN_REGISTER_TTL_SECS, MAX_REGISTER_TTL_SECS);
        let expires_at_ms = input.now_ms.saturating_add((ttl_secs as i64) * 1000);

        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, s| s.expires_at_ms >= input.now_ms);
            if guard.len() >= MAX_ACTIVE_REGISTER_SESSIONS {
                return Err(IpcError::conflict(
                    "活跃注册事务会话已达上限，请先完成或中止既有会话",
                ));
            }
            guard.insert(
                session_id.clone(),
                RegisterSession {
                    session_id: session_id.clone(),
                    client_id: input.client_id.trim().to_string(),
                    platform_name: platform_name.to_string(),
                    platform_domain: domain.clone(),
                    reserved_entity_id: entity.id.clone(),
                    email_entity_id: clean_email_id.clone(),
                    generated_password: password.clone(),
                    started_at_ms: input.now_ms,
                    expires_at_ms,
                    otp_consumed: false,
                },
            );
        }

        let platform_policy = crate::core::policy_engine::registration_policy_summary_for_domain(
            db,
            platform_name,
            &domain,
            input.now_ms,
        );

        Ok(json!({
            "session_id": session_id,
            "reserved_entity_id": entity.id,
            "platform_name": platform_name,
            "platform_domain": domain,
            "email_entity_id": clean_email_id,
            "email_address": email_address,
            "generated_password": password.as_str(),
            "requires_human_handover": true,
            "handover_fields": ["bank_card", "phone_sms", "government_id"],
            "platform_policy": platform_policy,
            "started_at_ms": input.now_ms,
            "expires_at_ms": expires_at_ms,
        }))
    }

    /// 阶段 2：`wait_otp` — 严格按会话启动时间与发件域过滤 `mail_messages`，仅提取 6 位 OTP 或单条 HTTPS 验证链接，单次即焚。
    pub fn wait_otp(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        client_id: &str,
        session_id: &str,
        burn_on_miss: bool,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let sid = session_id.trim();
        let cid = client_id.trim();
        let (platform_domain, started_at_ms, expired) = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(sess) = guard.get_mut(sid) else {
                return Err(IpcError::not_found("注册会话不存在或已销毁"));
            };
            if sess.client_id != cid {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "无权访问其他客户端的注册事务会话".to_string(),
                    detail: Some("MCP_LEASE_CLIENT_MISMATCH".to_string()),
                });
            }
            if sess.otp_consumed {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "该注册会话的 OTP 接码通道已单次焚毁，禁止重复读取".to_string(),
                    detail: Some("MCP_REGISTER_OTP_ALREADY_CONSUMED".to_string()),
                });
            }
            let is_expired = now_ms > sess.expires_at_ms;
            if is_expired {
                sess.otp_consumed = true;
            }
            (sess.platform_domain.clone(), sess.started_at_ms, is_expired)
        };

        if expired {
            return Ok(json!({
                "session_id": sid,
                "status": "timeout",
                "burned": true,
            }));
        }

        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, from_address, subject, received_at, verification_code_ref_json, body_text_ref_json \
                 FROM mail_messages \
                 WHERE deleted_at IS NULL AND received_at >= ?1 \
                 ORDER BY received_at DESC LIMIT 32;",
            )
            .map_err(|e| IpcError::storage(format!("查询注册验证邮件失败: {e}")))?;

        let rows = stmt
            .query_map([started_at_ms], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| IpcError::storage(format!("读取注册验证邮件行失败: {e}")))?;

        for row in rows.flatten() {
            let (msg_id, from_addr, subject, received_at, otp_ref_json, body_ref_json) = row;
            if !sender_matches_platform_domain(&from_addr, &platform_domain) {
                continue;
            }
            let matched_domain = extract_domain_from_address(&from_addr).unwrap_or_default();

            if let Some(ref_json) = otp_ref_json.as_deref() {
                if let Some(blob_id) = serde_json::from_str::<Value>(ref_json)
                    .ok()
                    .and_then(|v| {
                        v.get("cold_blob_id")
                            .or_else(|| v.get("blob_id"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                {
                    if let Ok(Some(code)) = cold.open_salted_otp(&blob_id, &msg_id) {
                        if let Some(six) = extract_six_digit_otp(code.as_str()) {
                            self.mark_otp_consumed(sid);
                            return Ok(json!({
                                "session_id": sid,
                                "status": "matched",
                                "otp_code": six,
                                "verify_url": Value::Null,
                                "matched_from_domain": matched_domain,
                                "received_at": received_at,
                                "burned": true,
                            }));
                        }
                    }
                }
            }

            let mut candidate_text = subject;
            if let Some(ref_json) = body_ref_json.as_deref() {
                if let Ok(blob_ref) = serde_json::from_str::<ColdBlobRef>(ref_json) {
                    if let Ok(bytes) = cold.open_salted_bytes(&blob_ref.blob_id) {
                        if let Ok(text) = String::from_utf8(bytes.to_vec()) {
                            candidate_text.push('\n');
                            candidate_text.push_str(&text);
                        }
                    } else if let Ok(bytes) = cold.get(&blob_ref.blob_id) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            candidate_text.push('\n');
                            candidate_text.push_str(&text);
                        }
                    }
                }
            }

            let otp_opt = extract_six_digit_otp(&candidate_text);
            let url_opt = extract_verify_https_url(&candidate_text, &platform_domain);
            if otp_opt.is_some() || url_opt.is_some() {
                self.mark_otp_consumed(sid);
                return Ok(json!({
                    "session_id": sid,
                    "status": "matched",
                    "otp_code": otp_opt,
                    "verify_url": url_opt,
                    "matched_from_domain": matched_domain,
                    "received_at": received_at,
                    "burned": true,
                }));
            }
        }

        if burn_on_miss {
            self.mark_otp_consumed(sid);
            return Ok(json!({
                "session_id": sid,
                "status": "timeout",
                "burned": true,
            }));
        }

        Ok(json!({
            "session_id": sid,
            "status": "waiting",
            "burned": false,
        }))
    }

    fn mark_otp_consumed(&self, session_id: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(sess) = guard.get_mut(session_id) {
            sess.otp_consumed = true;
        }
    }

    /// 阶段 3：`backfill` — 加密回填 TOTP/恢复码/API Key 并提交 `StagingSource::Mcp` 提案与依赖边，随即销毁会话。
    pub fn backfill(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        input: RegisterBackfillInput<'_>,
    ) -> Result<Value, IpcError> {
        let sid = input.session_id.trim();
        let cid = input.client_id.trim();
        let sess = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(existing) = guard.get(sid) else {
                return Err(IpcError::not_found("注册会话不存在或已销毁"));
            };
            if existing.client_id != cid {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "无权回填其他客户端的注册事务会话".to_string(),
                    detail: Some("MCP_LEASE_CLIENT_MISMATCH".to_string()),
                });
            }
            guard.remove(sid).expect("checked present")
        };

        let mut cold_blob_refs = Vec::new();
        if let Some(totp) = input.totp_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let blob = cold
                .put(totp.as_bytes(), Some("text/plain"))
                .map_err(|e| IpcError::storage(format!("加密 TOTP 种子失败: {e}")))?;
            cold_blob_refs.push(StagingColdBlobSlot {
                pointer_field: ColdBlobPointerField::TotpSecretRef,
                secret_ref: Some(SecretRef {
                    kind: SecretKind::TotpSecret,
                    cold_blob_id: blob.blob_id,
                    hint: Some("mcp_register_backfill".to_string()),
                }),
                cold_blob_ref: None,
            });
        }
        if let Some(codes) = input
            .recovery_codes
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let blob = cold
                .put(codes.as_bytes(), Some("text/plain"))
                .map_err(|e| IpcError::storage(format!("加密恢复码失败: {e}")))?;
            cold_blob_refs.push(StagingColdBlobSlot {
                pointer_field: ColdBlobPointerField::BackupCodesRef,
                secret_ref: Some(SecretRef {
                    kind: SecretKind::BackupCodes,
                    cold_blob_id: blob.blob_id,
                    hint: Some("mcp_register_backfill".to_string()),
                }),
                cold_blob_ref: None,
            });
        }
        if let Some(api_key) = input.api_key.map(str::trim).filter(|s| !s.is_empty()) {
            let blob = cold
                .put(api_key.as_bytes(), Some("text/plain"))
                .map_err(|e| IpcError::storage(format!("加密 API Key 失败: {e}")))?;
            cold_blob_refs.push(StagingColdBlobSlot {
                pointer_field: ColdBlobPointerField::ApiExportRef,
                secret_ref: Some(SecretRef {
                    kind: SecretKind::ApiKey,
                    cold_blob_id: blob.blob_id,
                    hint: Some("mcp_register_backfill".to_string()),
                }),
                cold_blob_ref: None,
            });
        }

        let mut field_patches = Vec::new();
        if let Some(handle) = input
            .account_handle
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            field_patches.push(StagingFieldPatch {
                field_path: AllowedMetadataFieldPath::AttributesHandle,
                op: StagingFieldPatchOp::Set,
                value: Some(MetadataPatchValue::Text(handle.to_string())),
            });
        }
        let mut note_parts = vec![format!("Backfilled domain={}", sess.platform_domain)];
        if let Some(exp) = input.expires_at.map(str::trim).filter(|s| !s.is_empty()) {
            note_parts.push(format!("expires_at={exp}"));
        }
        if let Some(extra) = input.notes.map(str::trim).filter(|s| !s.is_empty()) {
            note_parts.push(extra.to_string());
        }
        field_patches.push(StagingFieldPatch {
            field_path: AllowedMetadataFieldPath::AttributesNotes,
            op: StagingFieldPatchOp::Set,
            value: Some(MetadataPatchValue::Text(note_parts.join(" | "))),
        });

        let mut edge_items = Vec::new();
        if let Some(email_id) = sess.email_entity_id.clone() {
            edge_items.push(StagingEdgeItem {
                item_id: "register-email-edge-1".to_string(),
                action: StagingAction::Create,
                target_edge_id: None,
                expected_target_revision: None,
                from_entity_id: sess.reserved_entity_id.clone(),
                to_entity_id: email_id,
                relation: EdgeRelation::RegisteredWith,
                group_id: None,
                metadata: None,
            });
        }

        let expected_rev = staging::entity_revision(db.conn(), &sess.reserved_entity_id)?;
        let proposal_req = CreateStagingProposalRequest {
            source: StagingSource::Mcp,
            actor: Actor::Agent,
            target_entity_id: Some(sess.reserved_entity_id.clone()),
            expected_target_revision: Some(expected_rev.clone()),
            action: StagingAction::Update,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "register-backfill-entity-1".to_string(),
                    action: StagingAction::Update,
                    target_entity_id: Some(sess.reserved_entity_id.clone()),
                    expected_target_revision: Some(expected_rev),
                    entity_type: EntityType::PlatformAccount,
                    display_name: Some(sess.platform_name.clone()),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec!["registered".to_string(), "mcp_backfill".to_string()],
                    attributes: None,
                    field_patches,
                    cold_blob_refs,
                }],
                edge_items,
                note: Some(format!(
                    "session.register backfill for {} ({})",
                    sess.platform_name, sess.platform_domain
                )),
            },
            diff_summary: None,
        };

        let proposal = staging::create_staging_proposal(db, cold, &proposal_req)?;
        let reserved_id = sess.reserved_entity_id.clone();
        drop(sess);

        Ok(json!({
            "session_id": sid,
            "reserved_entity_id": reserved_id,
            "proposal_id": proposal.id,
            "source": proposal.source,
            "status": "backfilled_to_staging",
            "session_destroyed": true,
        }))
    }

    /// 阶段 4：`abort` — 标记草稿实体为 `register_aborted` 并立即销毁零化会话。
    pub fn abort(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        client_id: &str,
        session_id: &str,
    ) -> Result<Value, IpcError> {
        let sid = session_id.trim();
        let cid = client_id.trim();
        let sess = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(existing) = guard.get(sid) else {
                return Err(IpcError::not_found("注册会话不存在或已销毁"));
            };
            if existing.client_id != cid {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "无权中止其他客户端的注册事务会话".to_string(),
                    detail: Some("MCP_LEASE_CLIENT_MISMATCH".to_string()),
                });
            }
            guard.remove(sid).expect("checked present")
        };

        if let Ok(detail) = repo::get_entity(db, &sess.reserved_entity_id) {
            let mut tags = detail.entity.tags;
            tags.retain(|t| t != "register_reserved");
            if !tags.iter().any(|t| t == "register_aborted") {
                tags.push("register_aborted".to_string());
            }
            let _ = repo::upsert_entity(
                db,
                cold,
                &UpsertEntityRequest {
                    id: Some(detail.entity.id),
                    display_name: format!("{} (Aborted)", sess.platform_name),
                    region_code: detail.entity.region_code,
                    group_ids: detail.entity.group_ids,
                    status: Some(detail.entity.status),
                    tags,
                    attributes: detail.entity.attributes,
                    change_source: Some(ChangeSource::AiProposal),
                    note: Some("session.register aborted".to_string()),
                },
            );
        }

        let reserved_id = sess.reserved_entity_id.clone();
        drop(sess);

        Ok(json!({
            "session_id": sid,
            "reserved_entity_id": reserved_id,
            "status": "aborted",
            "session_destroyed": true,
        }))
    }
}

fn generate_session_id() -> Result<String, IpcError> {
    let mut entropy = [0u8; 16];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| IpcError::storage(format!("生成注册会话 ID 失败: {e}")))?;
    let mut out = String::with_capacity(40);
    out.push_str("avreg_");
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn generate_exclusive_password(len: usize) -> Result<Zeroizing<String>, IpcError> {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_+=";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=";

    let target_len = len.max(16);
    let mut buf = vec![0u8; target_len];
    getrandom::getrandom(&mut buf)
        .map_err(|e| IpcError::storage(format!("生成强随机密码失败: {e}")))?;

    let mut chars = Vec::with_capacity(target_len);
    chars.push(UPPER[(buf[0] as usize) % UPPER.len()] as char);
    chars.push(LOWER[(buf[1] as usize) % LOWER.len()] as char);
    chars.push(DIGIT[(buf[2] as usize) % DIGIT.len()] as char);
    chars.push(SYM[(buf[3] as usize) % SYM.len()] as char);
    for &b in &buf[4..] {
        chars.push(ALL[(b as usize) % ALL.len()] as char);
    }
    Ok(Zeroizing::new(chars.into_iter().collect()))
}

pub fn extract_domain_from_address(from_address: &str) -> Option<String> {
    let trimmed = from_address.trim();
    let inner = if let (Some(l), Some(r)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if r > l {
            &trimmed[l + 1..r]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let domain = inner
        .rsplit('@')
        .next()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() || !domain.contains('.') {
        return None;
    }
    Some(domain)
}

pub fn sender_matches_platform_domain(from_address: &str, platform_domain: &str) -> bool {
    let Some(sender_domain) = extract_domain_from_address(from_address) else {
        return false;
    };
    let target = platform_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    sender_domain == target || sender_domain.ends_with(&format!(".{target}"))
}

pub fn extract_six_digit_otp(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start == 6 {
                return Some(text[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn extract_verify_https_url(text: &str, platform_domain: &str) -> Option<String> {
    let target = platform_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\'' | '(' | ')' | ',' | ';'));
        if !cleaned.starts_with("https://") {
            continue;
        }
        let Some(host) = http_proxy::normalize_host_from_url_or_domain(cleaned) else {
            continue;
        };
        if host == target || host.ends_with(&format!(".{target}")) {
            return Some(cleaned.to_string());
        }
    }
    None
}
