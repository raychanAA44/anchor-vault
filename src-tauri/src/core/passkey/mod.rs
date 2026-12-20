//! Wave R6-2A 原生 Passkey 生命周期与 FIDO CXF v1.0 无损迁移引擎。
//!
//! 安全不变量：
//! * 私钥只以 PKCS#8 DER 经 `AVPK1\0` 头封装（`blob_kind = 6`）写入加密冷块，绝不入 SQL / FTS5；
//! * `backup_eligible` / `credential_id_b64u` / `rp_id` / `cose_alg` 由 Schema v11 触发器锁死不可变；
//! * 断言签名前强制校验 Top-Level Origin 与 rp_id 归属（ADV-13），`sign_count` 单调递增并写哈希链审计。

pub mod crypto;
pub mod cxf;
pub mod origin;

#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::audit_chain::append_audit_event;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{IpcError, IpcErrorCode};

use self::crypto::{
    assertion_signature_input, b64u_decode, b64u_encode, blob_header_kind, build_authenticator_data,
    build_client_data_json, generate_key, public_key_raw_from_pkcs8, sign_assertion,
    unwrap_private_key_blob, verify_signature, webauthn_flags, wrap_private_key_blob,
    PasskeyAlgorithm, PASSKEY_BLOB_MIME,
};

pub(crate) const AUDIT_ACTOR: &str = "user";
pub(crate) const CXF_META_HINT: &str = "cxf-item-v1";

const PASSKEY_COLUMNS: &str = "id, entity_id, credential_id_b64u, rp_id, rp_name, user_handle_b64u, \
    user_name, cose_alg, sign_count, backup_eligible, backup_state, aaguid, private_key_blob_id, \
    transports_json, last_used_at, created_at, updated_at";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub entity_id: Option<String>,
    pub credential_id_b64u: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64u: String,
    pub user_name: String,
    pub cose_alg: i16,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub aaguid: String,
    pub private_key_blob_id: String,
    pub transports: Vec<String>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePasskeyInput {
    #[serde(default)]
    pub entity_id: Option<String>,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_handle_b64u: Option<String>,
    #[serde(default)]
    pub user_name: String,
    #[serde(default = "default_cose_alg")]
    pub cose_alg: i16,
    #[serde(default = "default_true")]
    pub backup_eligible: bool,
    #[serde(default)]
    pub backup_state: bool,
    #[serde(default)]
    pub aaguid: Option<String>,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default)]
    pub origin: Option<String>,
}

fn default_cose_alg() -> i16 {
    crypto::COSE_ALG_ES256
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignAssertionInput {
    pub passkey_id: String,
    pub origin: String,
    #[serde(default)]
    pub rp_id: Option<String>,
    pub challenge: String,
    #[serde(default = "default_true")]
    pub user_present: bool,
    #[serde(default = "default_true")]
    pub user_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignAssertionResult {
    pub passkey_id: String,
    pub credential_id_b64u: String,
    pub rp_id: String,
    pub authenticator_data_b64u: String,
    pub client_data_json_b64u: String,
    pub signature_b64u: String,
    pub sign_count: u32,
    pub cose_alg: i16,
    pub flags: u8,
    pub signed_at: i64,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletePasskeyResult {
    pub passkey_id: String,
    pub deleted: bool,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn validation_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

pub(crate) fn adv13_rejected(reason: impl AsRef<str>) -> IpcError {
    validation_error(
        "Passkey 原点/公共后缀安全边界校验失败",
        format!("ADV_13_ORIGIN_REJECTED; {}", reason.as_ref()),
    )
}

pub(crate) fn random_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = crate::core::crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", crate::core::crypto::hex_encode(&bytes)))
}

fn storage_err(context: &str, err: impl std::fmt::Display) -> IpcError {
    IpcError::storage(format!("{context}: {err}"))
}

pub(crate) fn storage_error_pub(context: &str, err: impl std::fmt::Display) -> IpcError {
    storage_err(context, err)
}

fn map_passkey_row(row: &Row<'_>) -> rusqlite::Result<PasskeyRecord> {
    let transports_json: String = row.get(13)?;
    let transports: Vec<String> = serde_json::from_str(&transports_json).unwrap_or_default();
    let sign_count_i64: i64 = row.get(8)?;
    Ok(PasskeyRecord {
        id: row.get(0)?,
        entity_id: row.get(1)?,
        credential_id_b64u: row.get(2)?,
        rp_id: row.get(3)?,
        rp_name: row.get(4)?,
        user_handle_b64u: row.get(5)?,
        user_name: row.get(6)?,
        cose_alg: row.get(7)?,
        sign_count: sign_count_i64.max(0) as u32,
        backup_eligible: row.get::<_, i64>(9)? != 0,
        backup_state: row.get::<_, i64>(10)? != 0,
        aaguid: row.get(11)?,
        private_key_blob_id: row.get(12)?,
        transports,
        last_used_at: row.get(14)?,
        created_at: row.get(15)?,
        updated_at: row.get(16)?,
    })
}

fn validate_transports(transports: &[String]) -> Result<Vec<String>, IpcError> {
    let mut out = Vec::with_capacity(transports.len());
    for transport in transports {
        let trimmed = transport.trim();
        if trimmed.is_empty() || trimmed.len() > 32 {
            return Err(validation_error(
                "transport 非法",
                "PASSKEY_TRANSPORT_INVALID",
            ));
        }
        out.push(trimmed.to_ascii_lowercase());
    }
    Ok(out)
}

/// 生成并绑定一个原生 Passkey：私钥经 `AVPK1\0` + `blob_kind=6` 封装写入冷块。
pub fn create_passkey(
    db: &SqlCipherDb,
    cold: &ColdStore,
    input: &CreatePasskeyInput,
    now: i64,
) -> Result<PasskeyRecord, IpcError> {
    let alg = PasskeyAlgorithm::from_cose_alg(input.cose_alg).map_err(adv13_rejected)?;
    let rp_id = origin::validate_rp_id(&input.rp_id).map_err(adv13_rejected)?;
    if let Some(origin_text) = input.origin.as_deref() {
        if !origin_text.trim().is_empty() {
            origin::validate_origin_for_rp_id(origin_text, &rp_id).map_err(adv13_rejected)?;
        }
    }
    let rp_name = input.rp_name.trim().to_string();
    let user_name = input.user_name.trim().to_string();
    let user_handle_b64u = match input.user_handle_b64u.as_deref() {
        Some(value) if !value.trim().is_empty() => {
            let trimmed = value.trim();
            b64u_decode(trimmed).map_err(|err| validation_error("user_handle 非法", err))?;
            trimmed.to_string()
        }
        _ => {
            let random = crate::core::crypto::random_bytes::<16>()
                .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
            b64u_encode(&random)
        }
    };
    let transports = validate_transports(&input.transports)?;
    let transports_json = serde_json::to_string(&transports)
        .map_err(|err| storage_err("序列化 transports 失败", err))?;
    let aaguid = input.aaguid.as_deref().unwrap_or("").trim().to_string();

    let generated = generate_key(alg).map_err(|err| storage_err("Passkey 密钥生成失败", err))?;
    let payload = wrap_private_key_blob(alg, generated.pkcs8_der.as_slice());
    let expected_blob_id = crate::core::crypto::sha256_hex(payload.as_slice());
    let blob_existed = cold.stat(&expected_blob_id).is_ok();
    let blob_ref = cold
        .put(payload.as_slice(), Some(PASSKEY_BLOB_MIME))
        .map_err(|err| storage_err("Passkey 私钥冷块写入失败", err))?;

    let result = (|| -> Result<PasskeyRecord, IpcError> {
        let conn = db.conn();
        let tx = conn
            .unchecked_transaction()
            .map_err(|err| storage_err("开启 Passkey 创建事务失败", err))?;

        let entity_id = match input.entity_id.as_deref() {
            Some(existing) => {
                let trimmed = existing.trim();
                if trimmed.is_empty() {
                    return Err(validation_error(
                        "entity_id 不得为空",
                        "PASSKEY_ENTITY_INVALID",
                    ));
                }
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM entities WHERE id = ?1;",
                        params![trimmed],
                        |row| row.get(0),
                    )
                    .map_err(|err| storage_err("校验绑定实体失败", err))?;
                if count == 0 {
                    return Err(IpcError::not_found(format!("绑定实体不存在: {trimmed}")));
                }
                trimmed.to_string()
            }
            None => {
                let new_entity_id = random_id("ent")?;
                let display_name = if rp_name.is_empty() {
                    rp_id.clone()
                } else {
                    rp_name.clone()
                };
                let attributes = serde_json::json!({
                    "kind": "platform_account",
                    "platform_name": display_name,
                    "service_type": "social_custom",
                    "login_url": format!("https://{rp_id}"),
                    "handle": user_name,
                    "status": "active",
                });
                let attributes_json = serde_json::to_string(&attributes)
                    .map_err(|err| storage_err("序列化 Passkey 绑定实体失败", err))?;
                tx.execute(
                    "INSERT INTO entities (id, entity_type, display_name, region_code, status, \
                     attributes_json, risk_json, tags_json, created_at, updated_at) \
                     VALUES (?1, 'platform_account', ?2, NULL, 'normal', ?3, '[]', '[]', ?4, ?4);",
                    params![new_entity_id, display_name, attributes_json, now],
                )
                .map_err(|err| storage_err("创建 Passkey 绑定实体失败", err))?;
                new_entity_id
            }
        };

        let mut credential_id_b64u = String::new();
        for _ in 0..8 {
            let cred_bytes = crate::core::crypto::random_bytes::<32>()
                .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
            let candidate = b64u_encode(&cred_bytes);
            let exists: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM passkeys WHERE credential_id_b64u = ?1;",
                    params![candidate],
                    |row| row.get(0),
                )
                .map_err(|err| storage_err("校验 credential_id 唯一性失败", err))?;
            if exists == 0 {
                credential_id_b64u = candidate;
                break;
            }
        }
        if credential_id_b64u.is_empty() {
            return Err(IpcError::conflict("无法生成唯一 credential_id"));
        }

        let passkey_id = random_id("pk")?;
        tx.execute(
            "INSERT INTO passkeys (id, entity_id, credential_id_b64u, rp_id, rp_name, \
             user_handle_b64u, user_name, cose_alg, sign_count, backup_eligible, backup_state, \
             aaguid, private_key_blob_id, transports_json, last_used_at, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, ?11, ?12, ?13, NULL, ?14, ?14);",
            params![
                passkey_id,
                entity_id,
                credential_id_b64u,
                rp_id,
                rp_name,
                user_handle_b64u,
                user_name,
                i64::from(alg.cose_alg()),
                i64::from(input.backup_eligible),
                i64::from(input.backup_state),
                aaguid,
                blob_ref.blob_id,
                transports_json,
                now,
            ],
        )
        .map_err(|err| storage_err("写入 passkeys 表失败", err))?;

        append_audit_event(
            &tx,
            "passkey_create",
            AUDIT_ACTOR,
            Some(&passkey_id),
            &serde_json::json!({
                "passkey_id": passkey_id,
                "entity_id": entity_id,
                "rp_id": rp_id,
                "cose_alg": alg.cose_alg(),
                "credential_id_b64u": credential_id_b64u,
            }),
            now,
        )?;

        let record = tx
            .query_row(
                &format!("SELECT {PASSKEY_COLUMNS} FROM passkeys WHERE id = ?1;"),
                params![passkey_id],
                map_passkey_row,
            )
            .map_err(|err| storage_err("回读新建 Passkey 失败", err))?;

        tx.commit()
            .map_err(|err| storage_err("提交 Passkey 创建事务失败", err))?;
        Ok(record)
    })();

    if result.is_err() && !blob_existed {
        let _ = cold.delete_blob(&blob_ref.blob_id);
    }
    result
}

/// 按 `entity_id` / `rp_id` 过滤列出非敏 Passkey 元数据（零私钥返回）。
pub fn list_passkeys(
    db: &SqlCipherDb,
    entity_id: Option<&str>,
    rp_id: Option<&str>,
) -> Result<Vec<PasskeyRecord>, IpcError> {
    let normalized_rp = match rp_id {
        Some(value) if !value.trim().is_empty() => {
            Some(origin::validate_rp_id(value).map_err(adv13_rejected)?)
        }
        _ => None,
    };
    let entity_filter = entity_id.map(str::trim).filter(|s| !s.is_empty());
    let conn = db.conn();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {PASSKEY_COLUMNS} FROM passkeys \
             WHERE (?1 IS NULL OR entity_id = ?1) AND (?2 IS NULL OR rp_id = ?2) \
             ORDER BY created_at ASC, id ASC;"
        ))
        .map_err(|err| storage_err("准备 Passkey 列表查询失败", err))?;
    let rows = stmt
        .query_map(params![entity_filter, normalized_rp], map_passkey_row)
        .map_err(|err| storage_err("查询 Passkey 列表失败", err))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| storage_err("读取 Passkey 行失败", err))?);
    }
    Ok(out)
}

pub fn get_passkey(db: &SqlCipherDb, passkey_id: &str) -> Result<Option<PasskeyRecord>, IpcError> {
    let id = passkey_id.trim();
    if id.is_empty() {
        return Ok(None);
    }
    db.conn()
        .query_row(
            &format!("SELECT {PASSKEY_COLUMNS} FROM passkeys WHERE id = ?1;"),
            params![id],
            map_passkey_row,
        )
        .optional()
        .map_err(|err| storage_err("读取 Passkey 记录失败", err))
}

/// 生成标准 WebAuthn 断言：强校 Origin / rp_id，单调递增 `sign_count`，写哈希链审计。
pub fn sign_assertion_for_passkey(
    db: &SqlCipherDb,
    cold: &ColdStore,
    input: &SignAssertionInput,
    now: i64,
) -> Result<SignAssertionResult, IpcError> {
    let record = get_passkey(db, &input.passkey_id)?
        .ok_or_else(|| IpcError::not_found(format!("Passkey 不存在: {}", input.passkey_id)))?;
    let (normalized_origin, validated_rp) =
        origin::validate_origin_for_rp_id(&input.origin, &record.rp_id).map_err(adv13_rejected)?;
    if validated_rp != record.rp_id {
        return Err(adv13_rejected("origin 验证后的 rp_id 与存储不一致"));
    }
    if let Some(requested_rp) = input.rp_id.as_deref() {
        let normalized = origin::validate_rp_id(requested_rp).map_err(adv13_rejected)?;
        if normalized != record.rp_id {
            return Err(adv13_rejected("请求 rp_id 与 Passkey 绑定 rp_id 不一致"));
        }
    }
    if input.challenge.trim().is_empty() {
        return Err(validation_error(
            "challenge 不得为空",
            "PASSKEY_CHALLENGE_EMPTY",
        ));
    }

    let alg = PasskeyAlgorithm::from_cose_alg(record.cose_alg).map_err(adv13_rejected)?;
    let blob_bytes = Zeroizing::new(
        cold.get(&record.private_key_blob_id)
            .map_err(|err| storage_err("读取 Passkey 私钥冷块失败", err))?,
    );
    let (blob_alg, pkcs8_der) = unwrap_private_key_blob(blob_bytes.as_slice())
        .map_err(|err| storage_err("Passkey 冷块校验失败", err))?;
    if blob_alg != alg {
        return Err(IpcError::storage("Passkey 冷块算法与元数据不一致"));
    }

    let next_count = record
        .sign_count
        .checked_add(1)
        .ok_or_else(|| IpcError::conflict("sign_count 已达上限"))?;
    let flags = webauthn_flags(
        input.user_present,
        input.user_verified,
        record.backup_eligible,
        record.backup_state,
    );
    let authenticator_data = build_authenticator_data(&record.rp_id, flags, next_count);
    let client_data_json =
        build_client_data_json("webauthn.get", input.challenge.trim(), &normalized_origin);
    let signature_input = assertion_signature_input(&authenticator_data, &client_data_json);
    let signature = sign_assertion(alg, pkcs8_der.as_slice(), &signature_input)
        .map_err(|err| storage_err("Passkey 断言签名失败", err))?;
    let public_key_raw = public_key_raw_from_pkcs8(alg, pkcs8_der.as_slice())
        .map_err(|err| storage_err("Passkey 公钥推导失败", err))?;
    verify_signature(alg, &public_key_raw, &signature_input, &signature)
        .map_err(|err| storage_err("Passkey 签发自检失败", err))?;

    let conn = db.conn();
    let tx = conn
        .unchecked_transaction()
        .map_err(|err| storage_err("开启 Passkey 断言事务失败", err))?;
    let changed = tx
        .execute(
            "UPDATE passkeys SET sign_count = sign_count + 1, last_used_at = ?1, updated_at = ?1 \
             WHERE id = ?2 AND sign_count = ?3;",
            params![now, record.id, i64::from(record.sign_count)],
        )
        .map_err(|err| storage_err("递增 Passkey sign_count 失败", err))?;
    if changed != 1 {
        return Err(IpcError::conflict("Passkey sign_count 并发冲突"));
    }
    let audit = append_audit_event(
        &tx,
        "passkey_sign_assertion",
        AUDIT_ACTOR,
        Some(&record.id),
        &serde_json::json!({
            "passkey_id": record.id,
            "rp_id": record.rp_id,
            "origin": normalized_origin,
            "sign_count": next_count,
            "cose_alg": record.cose_alg,
        }),
        now,
    )?;
    tx.commit()
        .map_err(|err| storage_err("提交 Passkey 断言事务失败", err))?;

    Ok(SignAssertionResult {
        passkey_id: record.id,
        credential_id_b64u: record.credential_id_b64u,
        rp_id: record.rp_id,
        authenticator_data_b64u: b64u_encode(&authenticator_data),
        client_data_json_b64u: b64u_encode(&client_data_json),
        signature_b64u: b64u_encode(&signature),
        sign_count: next_count,
        cose_alg: record.cose_alg,
        flags,
        signed_at: now,
        audit_seq: audit.seq,
        audit_entry_hash: audit.entry_hash,
    })
}

/// 先写哈希链审计回执、后删除 Passkey 记录；提交后清理无引用私钥冷块。
pub fn delete_passkey(
    db: &SqlCipherDb,
    cold: &ColdStore,
    passkey_id: &str,
    now: i64,
) -> Result<DeletePasskeyResult, IpcError> {
    let record = get_passkey(db, passkey_id)?
        .ok_or_else(|| IpcError::not_found(format!("Passkey 不存在: {passkey_id}")))?;
    let conn = db.conn();
    let tx = conn
        .unchecked_transaction()
        .map_err(|err| storage_err("开启 Passkey 删除事务失败", err))?;
    let audit = append_audit_event(
        &tx,
        "passkey_delete",
        AUDIT_ACTOR,
        Some(&record.id),
        &serde_json::json!({
            "passkey_id": record.id,
            "rp_id": record.rp_id,
            "credential_id_b64u": record.credential_id_b64u,
        }),
        now,
    )?;
    tx.execute("DELETE FROM passkeys WHERE id = ?1;", params![record.id])
        .map_err(|err| storage_err("删除 Passkey 记录失败", err))?;
    tx.commit()
        .map_err(|err| storage_err("提交 Passkey 删除事务失败", err))?;

    let remaining: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM passkeys WHERE private_key_blob_id = ?1;",
            params![record.private_key_blob_id],
            |row| row.get(0),
        )
        .unwrap_or(1);
    if remaining == 0 {
        let _ = cold.delete_blob(&record.private_key_blob_id);
    }

    Ok(DeletePasskeyResult {
        passkey_id: record.id,
        deleted: true,
        audit_seq: audit.seq,
        audit_entry_hash: audit.entry_hash,
    })
}

/// 校验冷块负载头并返回 `blob_kind`（供验收与诊断核验 `blob_kind = 6`）。
pub fn passkey_blob_kind(cold: &ColdStore, blob_id: &str) -> Result<u8, IpcError> {
    let bytes = Zeroizing::new(
        cold.get(blob_id)
            .map_err(|err| storage_err("读取 Passkey 冷块失败", err))?,
    );
    blob_header_kind(bytes.as_slice()).map_err(|err| storage_err("解析 Passkey 冷块头失败", err))
}


