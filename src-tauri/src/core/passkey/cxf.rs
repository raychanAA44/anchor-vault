//! FIDO Credential Exchange Format (CXF) v1.0 无损双向迁移（DB-22 / ADV-13）。
//!
//! * 支持标准 CXF v1.0（`Header = version/exporterRpId/exporterDisplayName/timestamp/accounts`）
//!   与 Apple Passwords / Bitwarden 风格导出结构（含顶层 `exporter`、`collections`、`items` 兼容字段）；
//! * 覆盖 `basic-auth`、`totp`、`passkey`（PKCS#8 Base64URL 私钥 + backupEligible/backupState）、
//!   `note`、`custom-fields`；
//! * 导出必须以非空临时口令经 Argon2id + XChaCha20-Poly1305 封装，零明文落盘；
//! * 导入先完成全量校验与冷块准备，再在 SQLCipher 单事务内原子写入；任何失败回滚并清理新建冷块。

use std::collections::{HashMap, HashSet};

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::core::audit_chain::append_audit_event;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::IpcError;

use super::crypto::{
    b64u_decode, b64u_encode, parse_cxf_private_key, pkcs8_b64u_from_der, unwrap_private_key_blob,
    wrap_private_key_blob, PASSKEY_BLOB_MIME,
};
use super::{
    adv13_rejected, list_passkeys, origin, random_id, storage_error_pub, validation_error,
    PasskeyRecord, AUDIT_ACTOR, CXF_META_HINT,
};

pub const CXF_FORMAT_VERSION_MAJOR: u8 = 1;
pub const CXF_FORMAT_VERSION_MINOR: u8 = 0;
pub const CXF_ENVELOPE_FORMAT: &str = "anchor-vault.cxf.encrypted";
pub const CXF_ENVELOPE_VERSION: u32 = 1;
const CXF_EXPORT_RP_ID: &str = "anchor-vault.local";
const CXF_EXPORT_DISPLAY_NAME: &str = "Anchor Vault";
const DEFAULT_ACCOUNT_USERNAME: &str = "anchor-vault";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CxfExportOutcome {
    pub encrypted_archive: String,
    pub accounts_exported: usize,
    pub items_exported: usize,
    pub passkeys_exported: usize,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
    pub generated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CxfImportOutcome {
    pub accounts_imported: usize,
    pub items_imported: usize,
    pub passkeys_imported: usize,
    pub passwords_imported: usize,
    pub totp_imported: usize,
    pub notes_imported: usize,
    pub custom_fields_imported: usize,
    pub entities_created: usize,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredSecretSlot {
    path: Vec<Value>,
    blob_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredCxfMeta {
    av_cxf_meta: u32,
    account: Value,
    item: Value,
    secret_slots: Vec<StoredSecretSlot>,
    collections: Vec<Value>,
}

#[derive(Debug, Default)]
struct ItemCounts {
    passwords: usize,
    totp: usize,
    notes: usize,
    custom_fields: usize,
    passkeys: usize,
}

#[derive(Debug, Default)]
struct ExportCounts {
    accounts: usize,
    items: usize,
    passkeys: usize,
}

struct BlobTracker<'a> {
    cold: &'a ColdStore,
    created: Vec<String>,
}

impl<'a> BlobTracker<'a> {
    fn new(cold: &'a ColdStore) -> Self {
        Self {
            cold,
            created: Vec::new(),
        }
    }

    fn put(&mut self, plaintext: &[u8], mime: &str) -> Result<String, IpcError> {
        let expected_id = crate::core::crypto::sha256_hex(plaintext);
        let existed = self.cold.stat(&expected_id).is_ok();
        let blob_ref = self
            .cold
            .put(plaintext, Some(mime))
            .map_err(|err| storage_error_pub("写入 CXF 冷块失败", err))?;
        if !existed && !self.created.iter().any(|id| id == &blob_ref.blob_id) {
            self.created.push(blob_ref.blob_id.clone());
        }
        Ok(blob_ref.blob_id)
    }

    fn cleanup(&self) {
        for blob_id in &self.created {
            let _ = self.cold.delete_blob(blob_id);
        }
    }
}

// ---------------------------------------------------------------------------
// 加密信封：Argon2id + XChaCha20-Poly1305
// ---------------------------------------------------------------------------

fn envelope_aad(memory_kib: u32, iterations: u32, parallelism: u32, salt_b64: &str) -> String {
    format!(
        "anchor-vault:cxf:v1|argon2id|{memory_kib}|{iterations}|{parallelism}|{salt_b64}"
    )
}

/// 将 CXF JSON 明文封装为加密信封字符串（零明文落盘）。
pub fn encrypt_cxf_json(plaintext: &str, passphrase: &str) -> Result<String, IpcError> {
    if passphrase.trim().is_empty() {
        return Err(validation_error(
            "CXF 导出临时口令不得为空",
            "CXF_EXPORT_PASSPHRASE_REQUIRED",
        ));
    }
    let salt = crate::core::crypto::random_bytes::<{ crate::core::crypto::SALT_LEN }>()
        .map_err(|err| IpcError::storage(format!("生成 CXF 加密盐失败: {err}")))?;
    let salt_b64 = b64u_encode(&salt);
    let memory_kib = crate::core::crypto::DEFAULT_ARGON2_MEMORY_KIB;
    let iterations = crate::core::crypto::DEFAULT_ARGON2_ITERATIONS;
    let parallelism = crate::core::crypto::DEFAULT_ARGON2_PARALLELISM;
    let master = crate::core::crypto::derive_master_key(
        passphrase.as_bytes(),
        &salt,
        memory_kib,
        iterations,
        parallelism,
    )
    .map_err(|err| IpcError::storage(format!("CXF 导出口令派生失败: {err}")))?;
    let aad = envelope_aad(memory_kib, iterations, parallelism, &salt_b64);
    let sealed = crate::core::crypto::seal(
        master.as_bytes(),
        aad.as_bytes(),
        plaintext.as_bytes(),
    )
    .map_err(|err| IpcError::storage(format!("CXF 归档加密失败: {err}")))?;
    // 外层容器本身不打印任何明文。
    let envelope = json!({
        "format": CXF_ENVELOPE_FORMAT,
        "version": CXF_ENVELOPE_VERSION,
        "kdf": "argon2id",
        "cipher": "xchacha20poly1305",
        "argon2_params": {
            "memory_kib": memory_kib,
            "iterations": iterations,
            "parallelism": parallelism,
            "salt_b64": salt_b64,
        },
        "sealed_b64": b64u_encode(&sealed),
    });
    serde_json::to_string(&envelope)
        .map_err(|err| IpcError::storage(format!("序列化 CXF 加密信封失败: {err}")))
}

pub fn is_encrypted_cxf_envelope(payload: &str) -> bool {
    serde_json::from_str::<Value>(payload)
        .ok()
        .and_then(|value| {
            value
                .get("format")
                .and_then(Value::as_str)
                .map(|f| f == CXF_ENVELOPE_FORMAT)
        })
        .unwrap_or(false)
}

/// 解密加密 CXF 信封；任何字节篡改（AEAD 认证失败）或参数篡改均拒绝。
pub fn decrypt_cxf_envelope(
    payload: &str,
    passphrase: &str,
) -> Result<Zeroizing<String>, IpcError> {
    if passphrase.trim().is_empty() {
        return Err(validation_error(
            "解密 CXF 归档需要非空口令",
            "CXF_IMPORT_PASSPHRASE_REQUIRED",
        ));
    }
    let root: Value = serde_json::from_str(payload)
        .map_err(|err| validation_error("CXF 加密信封不是合法 JSON", err.to_string()))?;
    let object = root
        .as_object()
        .ok_or_else(|| validation_error("CXF 加密信封必须为 JSON 对象", "CXF_ENVELOPE_INVALID"))?;
    if object.get("format").and_then(Value::as_str) != Some(CXF_ENVELOPE_FORMAT)
        || object.get("version").and_then(Value::as_u64) != Some(u64::from(CXF_ENVELOPE_VERSION))
        || object.get("kdf").and_then(Value::as_str) != Some("argon2id")
        || object.get("cipher").and_then(Value::as_str) != Some("xchacha20poly1305")
    {
        return Err(validation_error(
            "CXF 加密信封头部不受支持",
            "CXF_ENVELOPE_UNSUPPORTED",
        ));
    }
    let params = object
        .get("argon2_params")
        .and_then(Value::as_object)
        .ok_or_else(|| validation_error("CXF 加密信封缺少 argon2_params", "CXF_ENVELOPE_INVALID"))?;
    let memory_kib = params
        .get("memory_kib")
        .and_then(Value::as_u64)
        .ok_or_else(|| validation_error("CXF 加密参数 memory_kib 缺失", "CXF_ENVELOPE_INVALID"))?;
    let iterations = params
        .get("iterations")
        .and_then(Value::as_u64)
        .ok_or_else(|| validation_error("CXF 加密参数 iterations 缺失", "CXF_ENVELOPE_INVALID"))?;
    let parallelism = params
        .get("parallelism")
        .and_then(Value::as_u64)
        .ok_or_else(|| validation_error("CXF 加密参数 parallelism 缺失", "CXF_ENVELOPE_INVALID"))?;
    if memory_kib < 8 * 1024
        || memory_kib > 512 * 1024
        || iterations == 0
        || iterations > 16
        || parallelism == 0
        || parallelism > 16
    {
        return Err(validation_error(
            "CXF 加密参数越界",
            "CXF_ENVELOPE_PARAMS_OUT_OF_RANGE",
        ));
    }
    let salt_b64 = params
        .get("salt_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| validation_error("CXF 加密盐缺失", "CXF_ENVELOPE_INVALID"))?;
    let salt_vec = b64u_decode(salt_b64)
        .map_err(|err| validation_error("CXF 加密盐解码失败", err))?;
    let salt: [u8; crate::core::crypto::SALT_LEN] = salt_vec.try_into().map_err(|_| {
        validation_error("CXF 加密盐长度非法", "CXF_ENVELOPE_SALT_INVALID")
    })?;
    let sealed_b64 = object
        .get("sealed_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| validation_error("CXF 密文缺失", "CXF_ENVELOPE_INVALID"))?;
    let sealed = b64u_decode(sealed_b64)
        .map_err(|err| validation_error("CXF 密文解码失败", err))?;
    let master = crate::core::crypto::derive_master_key(
        passphrase.as_bytes(),
        &salt,
        memory_kib as u32,
        iterations as u32,
        parallelism as u32,
    )
    .map_err(|err| IpcError::storage(format!("CXF 解密口令派生失败: {err}")))?;
    let aad = envelope_aad(
        memory_kib as u32,
        iterations as u32,
        parallelism as u32,
        salt_b64,
    );
    let opened = crate::core::crypto::open(master.as_bytes(), aad.as_bytes(), &sealed)
        .map_err(|_| validation_error("CXF 归档认证标签校验失败（密文被篡改或口令错误）", "CXF_ENVELOPE_AUTH_FAILED"))?;
    let text = String::from_utf8(opened)
        .map_err(|_| validation_error("CXF 归档解密后不是合法 UTF-8", "CXF_ENVELOPE_INVALID"))?;
    Ok(Zeroizing::new(text))
}

// ---------------------------------------------------------------------------
// JSON 辅助
// ---------------------------------------------------------------------------

fn obj<'a>(value: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>, IpcError> {
    value
        .as_object()
        .ok_or_else(|| validation_error(format!("{ctx} 必须为 JSON 对象"), "CXF_SCHEMA_INVALID"))
}

fn opt_string_field(
    object: &Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, IpcError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(validation_error(
            format!("{ctx}.{key} 必须为字符串"),
            "CXF_SCHEMA_INVALID",
        )),
    }
}

fn require_string_field(
    object: &Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<String, IpcError> {
    opt_string_field(object, key, ctx)?.ok_or_else(|| {
        validation_error(
            format!("{ctx} 缺少必填字段 {key}"),
            "CXF_SCHEMA_INVALID",
        )
    })
}

fn parse_string_array(value: Option<&Value>, ctx: &str) -> Result<Vec<String>, IpcError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    _ => {
                        return Err(validation_error(
                            format!("{ctx} 必须为字符串数组"),
                            "CXF_SCHEMA_INVALID",
                        ))
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(validation_error(
            format!("{ctx} 必须为数组"),
            "CXF_SCHEMA_INVALID",
        )),
    }
}

fn parse_bool_flex(value: Option<&Value>, default: bool, ctx: &str) -> Result<bool, IpcError> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(validation_error(
                format!("{ctx} 必须为布尔值"),
                "CXF_SCHEMA_INVALID",
            )),
        },
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(validation_error(
                format!("{ctx} 必须为布尔值"),
                "CXF_SCHEMA_INVALID",
            )),
        },
        Some(_) => Err(validation_error(
            format!("{ctx} 必须为布尔值"),
            "CXF_SCHEMA_INVALID",
        )),
    }
}

fn parse_version(value: Option<&Value>) -> Result<(), IpcError> {
    let Some(version) = value else {
        return Err(validation_error("CXF 缺少 version", "CXF_VERSION_UNSUPPORTED"));
    };
    match version {
        Value::Object(map) => {
            let major = map.get("major").and_then(Value::as_u64);
            let minor = map.get("minor").and_then(Value::as_u64);
            if major == Some(u64::from(CXF_FORMAT_VERSION_MAJOR))
                && minor == Some(u64::from(CXF_FORMAT_VERSION_MINOR))
            {
                Ok(())
            } else {
                Err(validation_error(
                    "CXF 版本不受支持（仅支持 1.0）",
                    "CXF_VERSION_UNSUPPORTED",
                ))
            }
        }
        Value::String(text) => {
            if text.trim() == "1.0" || text.trim() == "1.0.0" {
                Ok(())
            } else {
                Err(validation_error(
                    "CXF 版本不受支持（仅支持 1.0）",
                    "CXF_VERSION_UNSUPPORTED",
                ))
            }
        }
        _ => Err(validation_error("CXF version 格式非法", "CXF_VERSION_UNSUPPORTED")),
    }
}

fn editable_value(value: Option<&Value>, ctx: &str) -> Result<Option<String>, IpcError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Object(map)) => match map.get("value") {
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(validation_error(
                format!("{ctx} 的 value 必须为字符串"),
                "CXF_SCHEMA_INVALID",
            )),
            None => Err(validation_error(
                format!("{ctx} 缺少 value"),
                "CXF_SCHEMA_INVALID",
            )),
        },
        Some(_) => Err(validation_error(
            format!("{ctx} 必须为 EditableField 或字符串"),
            "CXF_SCHEMA_INVALID",
        )),
    }
}

fn blank_field(
    credential: &mut Value,
    field: &str,
    object_shape: bool,
    ctx: &str,
) -> Result<(), IpcError> {
    let map = credential.as_object_mut().ok_or_else(|| {
        validation_error(format!("{ctx} 必须为 JSON 对象"), "CXF_SCHEMA_INVALID")
    })?;
    if object_shape {
        let field_value = map.get_mut(field).ok_or_else(|| {
            validation_error(format!("{ctx} 缺少字段 {field}"), "CXF_SCHEMA_INVALID")
        })?;
        let field_map = field_value.as_object_mut().ok_or_else(|| {
            validation_error(format!("{ctx}.{field} 必须为 JSON 对象"), "CXF_SCHEMA_INVALID")
        })?;
        field_map.insert("value".to_string(), Value::String(String::new()));
    } else {
        map.insert(field.to_string(), Value::String(String::new()));
    }
    Ok(())
}

fn set_at_path(root: &mut Value, path: &[Value], replacement: Value) -> Result<(), String> {
    if path.is_empty() {
        *root = replacement;
        return Ok(());
    }
    match &path[0] {
        Value::String(key) => {
            let map = root
                .as_object_mut()
                .ok_or_else(|| "元数据路径父节点不是对象".to_string())?;
            let child = map
                .get_mut(key)
                .ok_or_else(|| format!("元数据路径键不存在: {key}"))?;
            set_at_path(child, &path[1..], replacement)
        }
        Value::Number(number) => {
            let index = number
                .as_u64()
                .ok_or_else(|| "元数据数组下标非法".to_string())? as usize;
            let array = root
                .as_array_mut()
                .ok_or_else(|| "元数据路径父节点不是数组".to_string())?;
            let child = array
                .get_mut(index)
                .ok_or_else(|| format!("元数据数组下标越界: {index}"))?;
            set_at_path(child, &path[1..], replacement)
        }
        _ => Err("元数据路径段类型非法".to_string()),
    }
}

fn validate_base32_secret(secret: &str) -> Result<(), IpcError> {
    let compact: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    if compact.is_empty() {
        return Err(validation_error("TOTP secret 为空", "CXF_TOTP_SECRET_INVALID"));
    }
    if !compact
        .chars()
        .all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c))
    {
        return Err(validation_error(
            "TOTP secret 不是合法 Base32",
            "CXF_TOTP_SECRET_INVALID",
        ));
    }
    Ok(())
}

fn parse_optional_cose_alg(credential: &Map<String, Value>) -> Result<Option<i16>, IpcError> {
    for key in ["coseAlg", "cose_alg", "alg"] {
        if let Some(value) = credential.get(key) {
            if value.is_null() {
                continue;
            }
            let number = match value {
                Value::Number(n) => n.as_i64(),
                Value::String(s) => s.trim().parse::<i64>().ok(),
                _ => None,
            }
            .ok_or_else(|| {
                validation_error("passkey cose_alg 非法", "CXF_PASSKEY_ALG_INVALID")
            })?;
            if number != i64::from(-7) && number != i64::from(-8) {
                return Err(validation_error(
                    format!("不支持的 cose_alg: {number}"),
                    "CXF_PASSKEY_ALG_UNSUPPORTED",
                ));
            }
            return Ok(Some(number as i16));
        }
    }
    Ok(None)
}

fn merge_collection(list: &mut Vec<Value>, incoming: Value) {
    let incoming_id = incoming.get("id").and_then(Value::as_str).map(str::to_string);
    if let Some(id) = incoming_id {
        if let Some(existing) = list
            .iter_mut()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id.as_str()))
        {
            let incoming_items = incoming
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if let Some(existing_map) = existing.as_object_mut() {
                let target = existing_map
                    .entry("items".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(target_array) = target.as_array_mut() {
                    for link in incoming_items {
                        if !target_array.iter().any(|v| v == &link) {
                            target_array.push(link);
                        }
                    }
                }
            }
            return;
        }
    }
    if !list.iter().any(|v| v == &incoming) {
        list.push(incoming);
    }
}

// ---------------------------------------------------------------------------
// 导出
// ---------------------------------------------------------------------------

fn entity_row_attrs(attributes_json: &str) -> Option<Value> {
    serde_json::from_str::<Value>(attributes_json).ok()
}

fn meta_blob_id_from_attributes(attrs: &Value) -> Option<String> {
    let session_ref = attrs.get("session_state_ref")?.as_object()?;
    if session_ref.get("hint").and_then(Value::as_str) != Some(CXF_META_HINT) {
        return None;
    }
    session_ref
        .get("cold_blob_id")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn passkey_credential_from_record(
    cold: &ColdStore,
    record: &PasskeyRecord,
    base: Option<&Value>,
) -> Result<Value, IpcError> {
    let blob_bytes = Zeroizing::new(
        cold.get(&record.private_key_blob_id)
            .map_err(|err| storage_error_pub("读取 Passkey 私钥冷块失败", err))?,
    );
    let (alg, pkcs8_der) =
        unwrap_private_key_blob(blob_bytes.as_slice()).map_err(|err| storage_error_pub("Passkey 冷块校验失败", err))?;
    if alg.cose_alg() != record.cose_alg {
        return Err(IpcError::storage("Passkey 冷块算法与元数据不一致"));
    }
    let key_b64u = pkcs8_b64u_from_der(pkcs8_der.as_slice());
    let mut map = base
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    map.insert("type".to_string(), Value::String("passkey".to_string()));
    map.insert(
        "credentialId".to_string(),
        Value::String(record.credential_id_b64u.clone()),
    );
    map.insert("rpId".to_string(), Value::String(record.rp_id.clone()));
    map.insert(
        "userHandle".to_string(),
        Value::String(record.user_handle_b64u.clone()),
    );
    map.insert(
        "username".to_string(),
        Value::String(record.user_name.clone()),
    );
    map.insert(
        "userName".to_string(),
        Value::String(record.user_name.clone()),
    );
    let display_name = map
        .get("userDisplayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| record.user_name.clone());
    map.insert(
        "userDisplayName".to_string(),
        Value::String(display_name),
    );
    map.insert("key".to_string(), Value::String(key_b64u));
    map.insert(
        "backupEligible".to_string(),
        Value::Bool(record.backup_eligible),
    );
    map.insert("backupState".to_string(), Value::Bool(record.backup_state));
    // FIDO CXF 2026-03-09 CDDL 勘误：选填数组 transports 为空时省略，不序列化空数组 []；
    // 若基线元数据携带 WebAuthn L3 `prf` 扩展对象则无损保留。
    if !record.transports.is_empty() {
        map.insert(
            "transports".to_string(),
            Value::Array(
                record
                    .transports
                    .iter()
                    .map(|t| Value::String(t.clone()))
                    .collect(),
            ),
        );
    } else {
        map.remove("transports");
    }
    if let Some(prf) = map.get("prf") {
        if prf.is_null() {
            map.remove("prf");
        }
    }
    Ok(Value::Object(map))
}

fn restore_item_from_meta(
    cold: &ColdStore,
    meta: StoredCxfMeta,
    passkeys_by_cred: &HashMap<String, PasskeyRecord>,
    exported_creds: &mut HashSet<String>,
) -> Result<Option<Value>, IpcError> {
    let mut item = meta.item;
    for slot in &meta.secret_slots {
        let bytes = Zeroizing::new(
            cold.get(&slot.blob_id)
                .map_err(|err| storage_error_pub("读取 CXF 迁移密料冷块失败", err))?,
        );
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| IpcError::storage("CXF 迁移密料冷块不是合法 UTF-8"))?;
        set_at_path(&mut item, &slot.path, Value::String(text))
            .map_err(|err| storage_error_pub("还原 CXF 迁移密料路径失败", err))?;
    }
    let Some(credentials) = item.get_mut("credentials").and_then(Value::as_array_mut) else {
        return Ok(Some(item));
    };
    let mut kept = Vec::with_capacity(credentials.len());
    for credential in credentials.drain(..) {
        let is_passkey = credential.get("type").and_then(Value::as_str) == Some("passkey");
        if is_passkey {
            let credential_id = credential
                .get("credentialId")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(record) = passkeys_by_cred.get(credential_id) {
                let rebuilt = passkey_credential_from_record(cold, record, Some(&credential))?;
                kept.push(rebuilt);
                exported_creds.insert(credential_id.to_string());
            }
            // 已被删除的 Passkey 不再导出。
        } else {
            kept.push(credential);
        }
    }
    *credentials = kept;
    if credentials.is_empty() {
        return Ok(None);
    }
    Ok(Some(item))
}

fn synthesize_native_item(
    cold: &ColdStore,
    entity_id: &str,
    display_name: &str,
    attrs: &Value,
    passkeys: &[PasskeyRecord],
    exported_creds: &mut HashSet<String>,
) -> Result<Option<Value>, IpcError> {
    let mut credentials = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut created_min: Option<i64> = None;
    let mut updated_max: Option<i64> = None;

    for record in passkeys {
        let cred = passkey_credential_from_record(cold, record, None)?;
        credentials.push(cred);
        exported_creds.insert(record.credential_id_b64u.clone());
        let url = format!("https://{}", record.rp_id);
        if !urls.contains(&url) {
            urls.push(url);
        }
        created_min = Some(created_min.map_or(record.created_at, |v| v.min(record.created_at)));
        updated_max = Some(updated_max.map_or(record.updated_at, |v| v.max(record.updated_at)));
    }

    let handle = attrs
        .get("handle")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(password_blob) = attrs
        .get("password_ref")
        .and_then(|r| r.get("cold_blob_id"))
        .and_then(Value::as_str)
    {
        let bytes = Zeroizing::new(
            cold.get(password_blob)
                .map_err(|err| storage_error_pub("读取账号密码冷块失败", err))?,
        );
        let password = String::from_utf8(bytes.to_vec())
            .map_err(|_| IpcError::storage("账号密码冷块不是合法 UTF-8"))?;
        let mut map = Map::new();
        map.insert("type".into(), Value::String("basic-auth".into()));
        if let Some(user) = &handle {
            map.insert(
                "username".into(),
                json!({"fieldType": "string", "value": user}),
            );
        }
        map.insert(
            "password".into(),
            json!({"fieldType": "concealed-string", "value": password}),
        );
        credentials.push(Value::Object(map));
    }
    if let Some(totp_blob) = attrs
        .get("totp_secret_ref")
        .and_then(|r| r.get("cold_blob_id"))
        .and_then(Value::as_str)
    {
        let bytes = Zeroizing::new(
            cold.get(totp_blob)
                .map_err(|err| storage_error_pub("读取 TOTP 冷块失败", err))?,
        );
        let secret = String::from_utf8(bytes.to_vec())
            .map_err(|_| IpcError::storage("TOTP 冷块不是合法 UTF-8"))?;
        let mut map = Map::new();
        map.insert("type".into(), Value::String("totp".into()));
        map.insert("secret".into(), Value::String(secret));
        map.insert("period".into(), json!(30));
        map.insert("digits".into(), json!(6));
        map.insert("algorithm".into(), Value::String("sha1".into()));
        if let Some(user) = &handle {
            map.insert("username".into(), Value::String(user.clone()));
        }
        credentials.push(Value::Object(map));
    }
    if credentials.is_empty() {
        return Ok(None);
    }
    if let Some(login_url) = attrs.get("login_url").and_then(Value::as_str) {
        if !login_url.is_empty() && !urls.contains(&login_url.to_string()) {
            urls.push(login_url.to_string());
        }
    }
    let created_secs = created_min.unwrap_or(0).max(0) / 1000;
    let modified_secs = updated_max.unwrap_or(created_min.unwrap_or(0)).max(0) / 1000;
    let item_id = b64u_encode(format!("item:{entity_id}").as_bytes());
    let mut item = Map::new();
    item.insert("id".into(), Value::String(item_id));
    item.insert("creationAt".into(), json!(created_secs));
    item.insert("modifiedAt".into(), json!(modified_secs));
    item.insert("title".into(), Value::String(display_name.to_string()));
    item.insert(
        "scope".into(),
        json!({"urls": urls, "androidApps": []}),
    );
    item.insert("credentials".into(), Value::Array(credentials));
    Ok(Some(Value::Object(item)))
}

fn build_export_document(
    db: &SqlCipherDb,
    cold: &ColdStore,
    now: i64,
) -> Result<(Value, ExportCounts), IpcError> {
    let all_passkeys = list_passkeys(db, None, None)?;
    let passkeys_by_cred: HashMap<String, PasskeyRecord> = all_passkeys
        .iter()
        .cloned()
        .map(|r| (r.credential_id_b64u.clone(), r))
        .collect();
    let mut passkeys_by_entity: HashMap<String, Vec<PasskeyRecord>> = HashMap::new();
    for record in &all_passkeys {
        if let Some(entity_id) = &record.entity_id {
            passkeys_by_entity
                .entry(entity_id.clone())
                .or_default()
                .push(record.clone());
        }
    }

    struct AccountBuilder {
        id: String,
        username: String,
        email: String,
        full_name: Option<String>,
        items: Vec<Value>,
        collections: Vec<Value>,
    }
    let mut accounts: Vec<AccountBuilder> = Vec::new();
    let mut account_index: HashMap<String, usize> = HashMap::new();
    let default_account_id = b64u_encode(b"anchor-vault-default-account");
    let mut exported_creds: HashSet<String> = HashSet::new();

    let ensure_account = |accounts: &mut Vec<AccountBuilder>,
                          index: &mut HashMap<String, usize>,
                          id: String,
                          username: String,
                          email: String,
                          full_name: Option<String>|
     -> usize {
        if let Some(existing) = index.get(&id) {
            return *existing;
        }
        let pos = accounts.len();
        accounts.push(AccountBuilder {
            id: id.clone(),
            username,
            email,
            full_name,
            items: Vec::new(),
            collections: Vec::new(),
        });
        index.insert(id, pos);
        pos
    };

    let mut entities_stmt = db
        .conn()
        .prepare(
            "SELECT id, display_name, attributes_json, tags_json, created_at, updated_at \
             FROM entities ORDER BY created_at ASC, id ASC;",
        )
        .map_err(|err| storage_error_pub("准备 CXF 导出实体查询失败", err))?;
    let entity_rows: Vec<(String, String, String, String, i64, i64)> = entities_stmt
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
        .map_err(|err| storage_error_pub("查询 CXF 导出实体失败", err))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| storage_error_pub("读取 CXF 导出实体行失败", err))?;

    for (entity_id, display_name, attributes_json, tags_json, created_at, updated_at) in entity_rows
    {
        let attrs = entity_row_attrs(&attributes_json).unwrap_or_else(|| json!({}));
        let meta_blob_id = meta_blob_id_from_attributes(&attrs);
        let entity_passkeys = passkeys_by_entity
            .get(&entity_id)
            .cloned()
            .unwrap_or_default();

        if let Some(meta_blob_id) = meta_blob_id {
            let bytes = Zeroizing::new(
                cold.get(&meta_blob_id)
                    .map_err(|err| storage_error_pub("读取 CXF 迁移元数据冷块失败", err))?,
            );
            let meta: StoredCxfMeta = serde_json::from_slice(bytes.as_slice())
                .map_err(|err| IpcError::storage(format!("CXF 迁移元数据损坏: {err}")))?;
            if meta.av_cxf_meta != 1 {
                return Err(IpcError::storage("CXF 迁移元数据版本不受支持"));
            }
            let Some(item) = restore_item_from_meta(
                cold,
                meta,
                &passkeys_by_cred,
                &mut exported_creds,
            )?
            else {
                continue;
            };
            // 重新读取 meta 的 account/collections 用于归属。
            let bytes_again = Zeroizing::new(
                cold.get(&meta_blob_id)
                    .map_err(|err| storage_error_pub("读取 CXF 迁移元数据冷块失败", err))?,
            );
            let meta_again: StoredCxfMeta = serde_json::from_slice(bytes_again.as_slice())
                .map_err(|err| IpcError::storage(format!("CXF 迁移元数据损坏: {err}")))?;
            let account_obj = meta_again.account.as_object().cloned().unwrap_or_default();
            let account_id = account_obj
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| default_account_id.clone());
            let username = account_obj
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let email = account_obj
                .get("email")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let full_name = account_obj
                .get("fullName")
                .and_then(Value::as_str)
                .map(str::to_string);
            let pos = ensure_account(
                &mut accounts,
                &mut account_index,
                account_id,
                username,
                email,
                full_name,
            );
            accounts[pos].items.push(item);
            for collection in meta_again.collections {
                merge_collection(&mut accounts[pos].collections, collection);
            }
            continue;
        }

        // 原生实体（vault_passkey_create 自动绑定实体或既有平台账号）：按需合成 CXF item。
        let _ = (tags_json, created_at, updated_at);
        if let Some(item) = synthesize_native_item(
            cold,
            &entity_id,
            &display_name,
            &attrs,
            &entity_passkeys,
            &mut exported_creds,
        )? {
            let pos = ensure_account(
                &mut accounts,
                &mut account_index,
                default_account_id.clone(),
                DEFAULT_ACCOUNT_USERNAME.to_string(),
                String::new(),
                Some(CXF_EXPORT_DISPLAY_NAME.to_string()),
            );
            accounts[pos].items.push(item);
        }
    }

    // 未绑定实体或实体缺失的 Passkey 也必须无损迁出。
    for record in &all_passkeys {
        if exported_creds.contains(&record.credential_id_b64u) {
            continue;
        }
        let cred = passkey_credential_from_record(cold, record, None)?;
        exported_creds.insert(record.credential_id_b64u.clone());
        let created_secs = record.created_at.max(0) / 1000;
        let modified_secs = record.updated_at.max(0) / 1000;
        let item = json!({
            "id": b64u_encode(format!("item:passkey:{}", record.id).as_bytes()),
            "creationAt": created_secs,
            "modifiedAt": modified_secs,
            "title": if record.rp_name.is_empty() { record.rp_id.clone() } else { record.rp_name.clone() },
            "scope": {"urls": [format!("https://{}", record.rp_id)], "androidApps": []},
            "credentials": [cred],
        });
        let pos = ensure_account(
            &mut accounts,
            &mut account_index,
            default_account_id.clone(),
            DEFAULT_ACCOUNT_USERNAME.to_string(),
            String::new(),
            Some(CXF_EXPORT_DISPLAY_NAME.to_string()),
        );
        accounts[pos].items.push(item);
    }

    let mut accounts_json = Vec::new();
    let mut flattened_collections = Vec::new();
    let mut flattened_items = Vec::new();
    let mut counts = ExportCounts::default();
    for account in accounts {
        if account.items.is_empty() {
            continue;
        }
        counts.accounts += 1;
        counts.items += account.items.len();
        for item in &account.items {
            if let Some(creds) = item.get("credentials").and_then(Value::as_array) {
                counts.passkeys += creds
                    .iter()
                    .filter(|c| c.get("type").and_then(Value::as_str) == Some("passkey"))
                    .count();
            }
            flattened_items.push(item.clone());
        }
        for collection in &account.collections {
            merge_collection(&mut flattened_collections, collection.clone());
        }
        let mut account_map = Map::new();
        account_map.insert("id".into(), Value::String(account.id));
        account_map.insert("username".into(), Value::String(account.username));
        account_map.insert("email".into(), Value::String(account.email));
        if let Some(full_name) = account.full_name {
            account_map.insert("fullName".into(), Value::String(full_name));
        }
        account_map.insert(
            "collections".into(),
            Value::Array(account.collections),
        );
        account_map.insert("items".into(), Value::Array(account.items));
        accounts_json.push(Value::Object(account_map));
    }

    let timestamp_secs = now.max(0) / 1000;
    let document = json!({
        "version": {"major": CXF_FORMAT_VERSION_MAJOR, "minor": CXF_FORMAT_VERSION_MINOR},
        "exporter": CXF_EXPORT_DISPLAY_NAME,
        "exporterRpId": CXF_EXPORT_RP_ID,
        "exporterDisplayName": CXF_EXPORT_DISPLAY_NAME,
        "timestamp": timestamp_secs,
        "accounts": accounts_json,
        "collections": flattened_collections,
        "items": flattened_items,
    });
    Ok((document, counts))
}

/// 导出加密 FIDO CXF v1.0 归档（非空导出口令 + 哈希链审计留痕）。
pub fn export_cxf(
    db: &SqlCipherDb,
    cold: &ColdStore,
    passphrase: &str,
    now: i64,
) -> Result<CxfExportOutcome, IpcError> {
    if passphrase.trim().is_empty() {
        return Err(validation_error(
            "CXF 导出临时口令不得为空",
            "CXF_EXPORT_PASSPHRASE_REQUIRED",
        ));
    }
    let (document, counts) = build_export_document(db, cold, now)?;
    let document_json = Zeroizing::new(
        serde_json::to_string(&document)
            .map_err(|err| IpcError::storage(format!("序列化 CXF 文档失败: {err}")))?,
    );
    let encrypted_archive = encrypt_cxf_json(document_json.as_str(), passphrase)?;
    let audit = append_audit_event(
        db.conn(),
        "cxf_export",
        AUDIT_ACTOR,
        None,
        &json!({
            "accounts": counts.accounts,
            "items": counts.items,
            "passkeys": counts.passkeys,
            "encrypted": true,
        }),
        now,
    )?;
    Ok(CxfExportOutcome {
        encrypted_archive,
        accounts_exported: counts.accounts,
        items_exported: counts.items,
        passkeys_exported: counts.passkeys,
        audit_seq: audit.seq,
        audit_entry_hash: audit.entry_hash,
        generated_at: now,
    })
}

// ---------------------------------------------------------------------------
// 导入
// ---------------------------------------------------------------------------

struct ParsedAccount {
    id: String,
    username: String,
    email: String,
    full_name: Option<String>,
    collections: Vec<Value>,
    items: Vec<Value>,
}

struct PreparedEntity {
    entity_id: String,
    display_name: String,
    attributes_json: String,
    tags_json: String,
    created_at: i64,
    updated_at: i64,
}

struct PreparedPasskey {
    entity_id: String,
    credential_id_b64u: String,
    rp_id: String,
    rp_name: String,
    user_handle_b64u: String,
    user_name: String,
    cose_alg: i16,
    backup_eligible: bool,
    backup_state: bool,
    aaguid: String,
    transports_json: String,
    private_key_blob_id: String,
    created_at: i64,
    updated_at: i64,
}

fn parse_accounts_from_document(root: &Value) -> Result<Vec<ParsedAccount>, IpcError> {
    let root_map = obj(root, "CXF 根")?;
    parse_version(root_map.get("version"))?;

    let mut accounts: Vec<ParsedAccount> = Vec::new();
    let mut seen_item_ids: HashSet<String> = HashSet::new();
    let mut seen_collections: HashSet<String> = HashSet::new();

    if let Some(accounts_value) = root_map.get("accounts") {
        let accounts_array = accounts_value.as_array().ok_or_else(|| {
            validation_error("CXF accounts 必须为数组", "CXF_SCHEMA_INVALID")
        })?;
        for (account_index, account_value) in accounts_array.iter().enumerate() {
            let account_map = obj(account_value, &format!("accounts[{account_index}]"))?;
            let id = opt_string_field(account_map, "id", "account")?
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| b64u_encode(format!("account-{account_index}").as_bytes()));
            let username = opt_string_field(account_map, "username", "account")?
                .unwrap_or_default();
            let email = opt_string_field(account_map, "email", "account")?.unwrap_or_default();
            let full_name = opt_string_field(account_map, "fullName", "account")?;
            let collections = match account_map.get("collections") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr.clone(),
                Some(_) => {
                    return Err(validation_error(
                        "account.collections 必须为数组",
                        "CXF_SCHEMA_INVALID",
                    ))
                }
            };
            for collection in &collections {
                if let Some(cid) = collection.get("id").and_then(Value::as_str) {
                    seen_collections.insert(cid.to_string());
                }
            }
            let items = match account_map.get("items") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    let mut parsed_items = Vec::with_capacity(arr.len());
                    for (item_index, item_value) in arr.iter().enumerate() {
                        obj(item_value, &format!("account[{account_index}].items[{item_index}]"))?;
                        if let Some(item_id) = item_value.get("id").and_then(Value::as_str) {
                            if !seen_item_ids.insert(item_id.to_string()) {
                                continue;
                            }
                        }
                        parsed_items.push(item_value.clone());
                    }
                    parsed_items
                }
                Some(_) => {
                    return Err(validation_error(
                        "account.items 必须为数组",
                        "CXF_SCHEMA_INVALID",
                    ))
                }
            };
            accounts.push(ParsedAccount {
                id,
                username,
                email,
                full_name,
                collections,
                items,
            });
        }
    }

    // 兼容 Apple Passwords / 顶层扁平 `items` / `collections` 导出风格；与嵌套重复的条目去重。
    let top_items = match root_map.get("items") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::new();
            for (idx, item_value) in arr.iter().enumerate() {
                obj(item_value, &format!("items[{idx}]"))?;
                if let Some(item_id) = item_value.get("id").and_then(Value::as_str) {
                    if !seen_item_ids.insert(item_id.to_string()) {
                        continue;
                    }
                }
                out.push(item_value.clone());
            }
            out
        }
        Some(_) => {
            return Err(validation_error(
                "CXF 顶层 items 必须为数组",
                "CXF_SCHEMA_INVALID",
            ))
        }
    };
    let top_collections: Vec<Value> = match root_map.get("collections") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr.clone(),
        Some(_) => {
            return Err(validation_error(
                "CXF 顶层 collections 必须为数组",
                "CXF_SCHEMA_INVALID",
            ))
        }
    };

    if !top_items.is_empty() {
        if let Some(first) = accounts.first_mut() {
            first.items.extend(top_items);
        } else {
            accounts.push(ParsedAccount {
                id: b64u_encode(b"anchor-vault-default-account"),
                username: DEFAULT_ACCOUNT_USERNAME.to_string(),
                email: String::new(),
                full_name: Some(CXF_EXPORT_DISPLAY_NAME.to_string()),
                collections: Vec::new(),
                items: top_items,
            });
        }
    }
    if !top_collections.is_empty() {
        let target = if let Some(first) = accounts.first_mut() {
            first
        } else {
            accounts.push(ParsedAccount {
                id: b64u_encode(b"anchor-vault-default-account"),
                username: DEFAULT_ACCOUNT_USERNAME.to_string(),
                email: String::new(),
                full_name: Some(CXF_EXPORT_DISPLAY_NAME.to_string()),
                collections: Vec::new(),
                items: Vec::new(),
            });
            accounts.last_mut().unwrap()
        };
        for collection in top_collections {
            let cid = collection.get("id").and_then(Value::as_str).map(str::to_string);
            if let Some(cid) = cid {
                if !seen_collections.insert(cid.clone()) {
                    continue;
                }
            }
            target.collections.push(collection);
        }
    }

    if accounts.iter().all(|a| a.items.is_empty()) {
        return Err(validation_error(
            "CXF 不包含任何可导入条目",
            "CXF_EMPTY",
        ));
    }
    Ok(accounts)
}

struct PendingItem {
    entity: PreparedEntity,
    passkeys: Vec<PreparedPasskey>,
    counts: ItemCounts,
}

struct ItemContext<'a, 'b, 'c> {
    tracker: &'a mut BlobTracker<'b>,
    entity_id: String,
    now: i64,
    counts: ItemCounts,
    secret_slots: Vec<StoredSecretSlot>,
    duplicate_credentials: &'c mut HashSet<String>,
}

fn process_credential(
    raw_cred: &Value,
    meta_cred: &mut Value,
    cred_index: usize,
    ctx: &mut ItemContext<'_, '_, '_>,
    state: &mut HandleState,
) -> Result<(), IpcError> {
    let cred = obj(raw_cred, &format!("credentials[{cred_index}]"))?;
    let ctype = require_string_field(cred, "type", "credential")?;
    let ptr = |tail: Vec<Value>| -> Vec<Value> {
        let mut path = vec![json!("credentials"), json!(cred_index)];
        path.extend(tail);
        path
    };
    match ctype.as_str() {
        "basic-auth" => {
            if let Some(username) =
                editable_value(cred.get("username"), "basic-auth.username")?
            {
                if state.handle.is_none() && !username.trim().is_empty() {
                    state.handle = Some(username);
                }
            }
            if let Some(password_value) = cred.get("password") {
                let object_shape = password_value.is_object();
                let password = editable_value(Some(password_value), "basic-auth.password")?
                    .unwrap_or_default();
                blank_field(meta_cred, "password", object_shape, "basic-auth")?;
                if !password.is_empty() {
                    let blob_id = ctx
                        .tracker
                        .put(password.as_bytes(), "application/octet-stream")?;
                    let mut tail = vec![json!("password")];
                    if object_shape {
                        tail.push(json!("value"));
                    }
                    ctx.secret_slots.push(StoredSecretSlot {
                        path: ptr(tail),
                        blob_id: blob_id.clone(),
                    });
                    if state.first_password_blob.is_none() {
                        state.first_password_blob = Some(blob_id);
                    }
                    ctx.counts.passwords += 1;
                }
            }
        }
        "totp" => {
            let secret = require_string_field(cred, "secret", "totp")?;
            validate_base32_secret(&secret)?;
            if let Some(period) = cred.get("period") {
                if !period.is_null() && period.as_u64().filter(|v| *v > 0).is_none() {
                    return Err(validation_error(
                        "totp.period 必须为正整数",
                        "CXF_SCHEMA_INVALID",
                    ));
                }
            }
            if let Some(digits) = cred.get("digits") {
                if !digits.is_null() && digits.as_u64().filter(|v| *v > 0).is_none() {
                    return Err(validation_error(
                        "totp.digits 必须为正整数",
                        "CXF_SCHEMA_INVALID",
                    ));
                }
            }
            if let Some(algorithm) = opt_string_field(cred, "algorithm", "totp")? {
                let algo = algorithm.trim().to_ascii_lowercase();
                if !matches!(algo.as_str(), "sha1" | "sha256" | "sha512") {
                    return Err(validation_error(
                        format!("不支持的 TOTP 算法: {algorithm}"),
                        "CXF_TOTP_ALGORITHM_UNSUPPORTED",
                    ));
                }
            }
            if let Some(username) = opt_string_field(cred, "username", "totp")? {
                if state.handle.is_none() && !username.trim().is_empty() {
                    state.handle = Some(username);
                }
            }
            let meta_map = meta_cred.as_object_mut().ok_or_else(|| {
                validation_error("totp credential 必须为对象", "CXF_SCHEMA_INVALID")
            })?;
            meta_map.insert("secret".to_string(), Value::String(String::new()));
            let blob_id = ctx
                .tracker
                .put(secret.as_bytes(), "application/octet-stream")?;
            ctx.secret_slots.push(StoredSecretSlot {
                path: ptr(vec![json!("secret")]),
                blob_id: blob_id.clone(),
            });
            if state.first_totp_blob.is_none() {
                state.first_totp_blob = Some(blob_id);
            }
            ctx.counts.totp += 1;
        }
        "passkey" => {
            let credential_id = require_string_field(cred, "credentialId", "passkey")?;
            let cred_bytes = b64u_decode(&credential_id).map_err(|err| {
                validation_error("passkey.credentialId 不是合法 Base64URL", err)
            })?;
            if cred_bytes.is_empty() {
                return Err(validation_error(
                    "passkey.credentialId 不得为空",
                    "CXF_PASSKEY_INVALID",
                ));
            }
            if !ctx.duplicate_credentials.insert(credential_id.clone()) {
                return Err(validation_error(
                    "CXF 包内存在重复的 passkey credentialId",
                    "CXF_DUPLICATE_CREDENTIAL_ID",
                ));
            }
            let rp_id_raw = require_string_field(cred, "rpId", "passkey")?;
            let rp_id = origin::validate_rp_id(&rp_id_raw).map_err(adv13_rejected)?;
            let user_handle = require_string_field(cred, "userHandle", "passkey")?;
            b64u_decode(&user_handle)
                .map_err(|err| validation_error("passkey.userHandle 非法", err))?;
            let username = match cred.get("username").or_else(|| cred.get("userName")) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    return Err(validation_error(
                        "passkey.username 必须为字符串",
                        "CXF_SCHEMA_INVALID",
                    ))
                }
            };
            let _user_display_name = opt_string_field(cred, "userDisplayName", "passkey")?;
            let key = require_string_field(cred, "key", "passkey")?;
            let declared_alg = parse_optional_cose_alg(cred)?;
            let (alg, pkcs8_der, _spki) =
                parse_cxf_private_key(&key, declared_alg).map_err(|err| {
                    validation_error("passkey 私钥格式非法", format!("CXF_PKCS8_INVALID; {err}"))
                })?;
            let backup_eligible =
                parse_bool_flex(cred.get("backupEligible"), true, "passkey.backupEligible")?;
            let backup_state =
                parse_bool_flex(cred.get("backupState"), false, "passkey.backupState")?;
            let transports = parse_string_array(cred.get("transports"), "passkey.transports")?;
            let aaguid = opt_string_field(cred, "aaguid", "passkey")?.unwrap_or_default();
            // WebAuthn L3 `prf` 扩展槽位（WO-GA2-T04）：允许 null 或对象，无损留存于加密元数据。
            if let Some(prf_val) = cred.get("prf") {
                if !prf_val.is_null() && !prf_val.is_object() {
                    return Err(validation_error(
                        "passkey.prf 必须为 JSON 对象或 null",
                        "CXF_PASSKEY_PRF_INVALID",
                    ));
                }
            }

            if let Some(meta_map) = meta_cred.as_object_mut() {
                meta_map.remove("key");
                if transports.is_empty() {
                    meta_map.remove("transports");
                }
            } else {
                return Err(validation_error(
                    "passkey credential 必须为对象",
                    "CXF_SCHEMA_INVALID",
                ));
            }
            let payload = wrap_private_key_blob(alg, pkcs8_der.as_slice());
            let blob_id = ctx
                .tracker
                .put(payload.as_slice(), PASSKEY_BLOB_MIME)?;
            state.pending_passkeys.push(PreparedPasskey {
                entity_id: ctx.entity_id.clone(),
                credential_id_b64u: credential_id,
                rp_id: rp_id.clone(),
                rp_name: String::new(), // 条目处理完成后以标题回填
                user_handle_b64u: user_handle,
                user_name: username.clone(),
                cose_alg: alg.cose_alg(),
                backup_eligible,
                backup_state,
                aaguid,
                transports_json: serde_json::to_string(&transports).unwrap_or_else(|_| "[]".into()),
                private_key_blob_id: blob_id,
                created_at: ctx.now,
                updated_at: ctx.now,
            });
            if state.handle.is_none() && !username.trim().is_empty() {
                state.handle = Some(username);
            }
            if state.primary_rp_id.is_none() {
                state.primary_rp_id = Some(rp_id);
            }
            ctx.counts.passkeys += 1;
        }
        "note" => {
            let content = editable_value(cred.get("content"), "note.content")?
                .ok_or_else(|| {
                    validation_error("note 缺少 content", "CXF_SCHEMA_INVALID")
                })?;
            let object_shape = cred.get("content").map(Value::is_object).unwrap_or(false);
            blank_field(meta_cred, "content", object_shape, "note")?;
            if !content.is_empty() {
                let blob_id = ctx
                    .tracker
                    .put(content.as_bytes(), "application/octet-stream")?;
                let mut tail = vec![json!("content")];
                if object_shape {
                    tail.push(json!("value"));
                }
                ctx.secret_slots.push(StoredSecretSlot {
                    path: ptr(tail),
                    blob_id,
                });
            }
            ctx.counts.notes += 1;
        }
        "custom-fields" => {
            let fields = match cred.get("fields") {
                Some(Value::Array(arr)) => arr.clone(),
                Some(_) => {
                    return Err(validation_error(
                        "custom-fields.fields 必须为数组",
                        "CXF_SCHEMA_INVALID",
                    ))
                }
                None => Vec::new(),
            };
            for (field_index, field) in fields.iter().enumerate() {
                ctx.counts.custom_fields += 1;
                let Some(field_map) = field.as_object() else {
                    continue;
                };
                let field_type = field_map
                    .get("fieldType")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if field_type.eq_ignore_ascii_case("concealed-string") {
                    let value = match field_map.get("value") {
                        Some(Value::String(s)) => s.clone(),
                        Some(_) => {
                            return Err(validation_error(
                                "custom-fields concealed-string value 必须为字符串",
                                "CXF_SCHEMA_INVALID",
                            ))
                        }
                        None => String::new(),
                    };
                    if let Some(meta_arr) = meta_cred
                        .get_mut("fields")
                        .and_then(Value::as_array_mut)
                    {
                        if let Some(target) = meta_arr.get_mut(field_index) {
                            if let Some(target_map) = target.as_object_mut() {
                                target_map
                                    .insert("value".to_string(), Value::String(String::new()));
                            }
                        }
                    }
                    if !value.is_empty() {
                        let blob_id = ctx
                            .tracker
                            .put(value.as_bytes(), "application/octet-stream")?;
                        ctx.secret_slots.push(StoredSecretSlot {
                            path: ptr(vec![
                                json!("fields"),
                                json!(field_index),
                                json!("value"),
                            ]),
                            blob_id,
                        });
                    }
                }
            }
        }
        // 未知凭证类型：按 CXF 规范最佳努力原样保留在加密元数据中，不丢失字段。
        _ => {}
    }
    Ok(())
}

#[derive(Default)]
struct HandleState {
    handle: Option<String>,
    first_password_blob: Option<String>,
    first_totp_blob: Option<String>,
    primary_rp_id: Option<String>,
    pending_passkeys: Vec<PreparedPasskey>,
}

fn prepare_item(
    raw_item: &Value,
    account: &ParsedAccount,
    tracker: &mut BlobTracker<'_>,
    now: i64,
    duplicate_credentials: &mut HashSet<String>,
) -> Result<PendingItem, IpcError> {
    let raw_map = obj(raw_item, "item")?;
    let title = opt_string_field(raw_map, "title", "item")?.unwrap_or_default();
    let tags = parse_string_array(raw_item.get("tags"), "item.tags")?;
    let login_url = raw_item
        .get("scope")
        .and_then(|scope| scope.get("urls"))
        .and_then(Value::as_array)
        .and_then(|urls| urls.first())
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut meta_item = raw_item.clone();
    let raw_creds: Vec<Value> = match raw_item.get("credentials") {
        Some(Value::Array(arr)) => arr.clone(),
        Some(_) => {
            return Err(validation_error(
                "item.credentials 必须为数组",
                "CXF_SCHEMA_INVALID",
            ))
        }
        None => {
            if raw_item.get("type").and_then(Value::as_str).is_some() {
                // 扁平条目风格：条目本身即单个 credential；元数据仅保留条目级字段 + 脱敏后的 credentials 数组，
                // 避免凭据明文/私钥在元数据中重复留存。
                let mut map = Map::new();
                for key in [
                    "id",
                    "creationAt",
                    "modifiedAt",
                    "title",
                    "subtitle",
                    "favorite",
                    "scope",
                    "tags",
                    "extensions",
                ] {
                    if let Some(value) = raw_map.get(key) {
                        map.insert(key.to_string(), value.clone());
                    }
                }
                map.insert(
                    "credentials".to_string(),
                    Value::Array(vec![raw_item.clone()]),
                );
                meta_item = Value::Object(map);
                vec![raw_item.clone()]
            } else {
                Vec::new()
            }
        }
    };
    if !meta_item.get("credentials").map(Value::is_array).unwrap_or(false) {
        meta_item
            .as_object_mut()
            .ok_or_else(|| validation_error("item 必须为对象", "CXF_SCHEMA_INVALID"))?
            .insert(
                "credentials".to_string(),
                Value::Array(raw_creds.clone()),
            );
    }

    let entity_id = random_id("ent")?;
    let mut state = HandleState::default();
    let (counts, secret_slots) = {
        let meta_creds = meta_item
            .get_mut("credentials")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| {
                validation_error("item.credentials 必须为数组", "CXF_SCHEMA_INVALID")
            })?;
        if meta_creds.len() != raw_creds.len() {
            return Err(validation_error(
                "item.credentials 结构不一致",
                "CXF_SCHEMA_INVALID",
            ));
        }
        let mut ctx = ItemContext {
            tracker: &mut *tracker,
            entity_id: entity_id.clone(),
            now,
            counts: ItemCounts::default(),
            secret_slots: Vec::new(),
            duplicate_credentials: &mut *duplicate_credentials,
        };
        for (idx, raw_cred) in raw_creds.iter().enumerate() {
            let meta_cred = meta_creds.get_mut(idx).ok_or_else(|| {
                validation_error("item.credentials 数组下标不一致", "CXF_SCHEMA_INVALID")
            })?;
            process_credential(raw_cred, meta_cred, idx, &mut ctx, &mut state)?;
        }
        (ctx.counts, ctx.secret_slots)
    };

    let rp_name = if title.trim().is_empty() {
        state
            .primary_rp_id
            .clone()
            .unwrap_or_else(|| "Anchor Vault Passkey".to_string())
    } else {
        title.trim().to_string()
    };
    for passkey in &mut state.pending_passkeys {
        passkey.rp_name = rp_name.clone();
    }

    let account_value = {
        let mut map = Map::new();
        map.insert("id".into(), Value::String(account.id.clone()));
        map.insert("username".into(), Value::String(account.username.clone()));
        map.insert("email".into(), Value::String(account.email.clone()));
        if let Some(full_name) = &account.full_name {
            map.insert("fullName".into(), Value::String(full_name.clone()));
        }
        Value::Object(map)
    };
    let meta = StoredCxfMeta {
        av_cxf_meta: 1,
        account: account_value,
        item: meta_item.clone(),
        secret_slots,
        collections: account.collections.clone(),
    };
    let meta_json = Zeroizing::new(
        serde_json::to_string(&meta)
            .map_err(|err| IpcError::storage(format!("序列化 CXF 迁移元数据失败: {err}")))?,
    );
    let meta_blob_id = tracker.put(meta_json.as_bytes(), "application/json")?;

    let display_name: String = if !title.trim().is_empty() {
        title.trim().chars().take(256).collect()
    } else if let Some(handle) = &state.handle {
        handle.chars().take(256).collect()
    } else {
        rp_name.chars().take(256).collect()
    };
    let display_name = if display_name.trim().is_empty() {
        "CXF Item".to_string()
    } else {
        display_name
    };

    let mut attrs = Map::new();
    attrs.insert("kind".into(), Value::String("platform_account".into()));
    attrs.insert("platform_name".into(), Value::String(display_name.clone()));
    attrs.insert("service_type".into(), Value::String("social_custom".into()));
    if let Some(url) = &login_url {
        attrs.insert("login_url".into(), Value::String(url.clone()));
    }
    if let Some(handle) = &state.handle {
        attrs.insert("handle".into(), Value::String(handle.clone()));
    }
    if let Some(blob_id) = &state.first_password_blob {
        attrs.insert(
            "password_ref".into(),
            json!({"kind": "password", "cold_blob_id": blob_id, "hint": "cxf"}),
        );
    }
    if let Some(blob_id) = &state.first_totp_blob {
        attrs.insert(
            "totp_secret_ref".into(),
            json!({"kind": "totp_secret", "cold_blob_id": blob_id}),
        );
    }
    attrs.insert(
        "session_state_ref".into(),
        json!({
            "kind": "session_state",
            "cold_blob_id": meta_blob_id,
            "hint": CXF_META_HINT,
        }),
    );
    attrs.insert("status".into(), Value::String("active".into()));
    let attributes_json = serde_json::to_string(&attrs)
        .map_err(|err| IpcError::storage(format!("序列化 CXF 导入实体属性失败: {err}")))?;
    let tags_json = serde_json::to_string(&tags)
        .map_err(|err| IpcError::storage(format!("序列化 CXF 导入标签失败: {err}")))?;

    let entity = PreparedEntity {
        entity_id,
        display_name,
        attributes_json,
        tags_json,
        created_at: now,
        updated_at: now,
    };
    Ok(PendingItem {
        entity,
        passkeys: state.pending_passkeys,
        counts,
    })
}

/// 导入标准或加密 FIDO CXF v1.0 归档：全量预校验 + 冷块追踪清理 + SQLCipher 单事务原子写入。
pub fn import_cxf(
    db: &SqlCipherDb,
    cold: &ColdStore,
    payload: &str,
    passphrase: Option<&str>,
    now: i64,
) -> Result<CxfImportOutcome, IpcError> {
    if payload.trim().is_empty() {
        return Err(validation_error("CXF 归档为空", "CXF_EMPTY"));
    }
    let decrypted_holder: Option<Zeroizing<String>> = if is_encrypted_cxf_envelope(payload) {
        let pass = passphrase.unwrap_or("");
        Some(decrypt_cxf_envelope(payload, pass)?)
    } else {
        None
    };
    let plaintext: &str = match &decrypted_holder {
        Some(text) => text.as_str(),
        None => payload,
    };
    let root: Value = serde_json::from_str(plaintext)
        .map_err(|err| validation_error("CXF 归档不是合法 JSON", format!("CXF_JSON_INVALID; {err}")))?;
    let accounts = parse_accounts_from_document(&root)?;

    let mut tracker = BlobTracker::new(cold);
    let mut duplicate_credentials: HashSet<String> = HashSet::new();
    let mut prepared_entities: Vec<PreparedEntity> = Vec::new();
    let mut prepared_passkeys: Vec<PreparedPasskey> = Vec::new();
    let mut totals = CxfImportOutcome {
        accounts_imported: 0,
        items_imported: 0,
        passkeys_imported: 0,
        passwords_imported: 0,
        totp_imported: 0,
        notes_imported: 0,
        custom_fields_imported: 0,
        entities_created: 0,
        audit_seq: 0,
        audit_entry_hash: String::new(),
    };
    let mut accounts_with_items: HashSet<String> = HashSet::new();

    let preparation: Result<(), IpcError> = (|| {
        for account in &accounts {
            for raw_item in &account.items {
                let mut pending = prepare_item(
                    raw_item,
                    account,
                    &mut tracker,
                    now,
                    &mut duplicate_credentials,
                )?;
                totals.passwords_imported += pending.counts.passwords;
                totals.totp_imported += pending.counts.totp;
                totals.notes_imported += pending.counts.notes;
                totals.custom_fields_imported += pending.counts.custom_fields;
                totals.passkeys_imported += pending.passkeys.len();
                // 以单调序号写入实体时间戳，保证导出遍历顺序与导入包顺序一致（往返无损）。
                let seq = totals.items_imported as i64;
                let ordered_ts = now.saturating_add(seq);
                pending.entity.created_at = ordered_ts;
                pending.entity.updated_at = ordered_ts;
                for passkey in &mut pending.passkeys {
                    passkey.created_at = ordered_ts;
                    passkey.updated_at = ordered_ts;
                }
                totals.items_imported += 1;
                accounts_with_items.insert(account.id.clone());
                prepared_entities.push(pending.entity);
                prepared_passkeys.extend(pending.passkeys);
            }
        }
        Ok(())
    })();
    if let Err(err) = preparation {
        tracker.cleanup();
        return Err(err);
    }
    totals.accounts_imported = accounts_with_items.len();
    totals.entities_created = prepared_entities.len();

    let outcome: Result<(u64, String), IpcError> = (|| {
        let conn = db.conn();
        let tx = conn
            .unchecked_transaction()
            .map_err(|err| storage_error_pub("开启 CXF 导入事务失败", err))?;
        for entity in &prepared_entities {
            tx.execute(
                "INSERT INTO entities (id, entity_type, display_name, region_code, status, \
                 attributes_json, risk_json, tags_json, created_at, updated_at) \
                 VALUES (?1, 'platform_account', ?2, NULL, 'normal', ?3, '[]', ?4, ?5, ?6);",
                params![
                    entity.entity_id,
                    entity.display_name,
                    entity.attributes_json,
                    entity.tags_json,
                    entity.created_at,
                    entity.updated_at,
                ],
            )
            .map_err(|err| storage_error_pub("写入 CXF 导入实体失败", err))?;
        }
        for passkey in &prepared_passkeys {
            let dup: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM passkeys WHERE credential_id_b64u = ?1;",
                    params![passkey.credential_id_b64u],
                    |row| row.get(0),
                )
                .map_err(|err| storage_error_pub("校验 Passkey credential_id 唯一性失败", err))?;
            if dup > 0 {
                return Err(IpcError::conflict(format!(
                    "Passkey credential_id 已存在: {}",
                    passkey.credential_id_b64u
                )));
            }
            tx.execute(
                "INSERT INTO passkeys (id, entity_id, credential_id_b64u, rp_id, rp_name, \
                 user_handle_b64u, user_name, cose_alg, sign_count, backup_eligible, backup_state, \
                 aaguid, private_key_blob_id, transports_json, last_used_at, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, ?11, ?12, ?13, NULL, ?14, ?15);",
                params![
                    random_id("pk")?,
                    passkey.entity_id,
                    passkey.credential_id_b64u,
                    passkey.rp_id,
                    passkey.rp_name,
                    passkey.user_handle_b64u,
                    passkey.user_name,
                    i64::from(passkey.cose_alg),
                    i64::from(passkey.backup_eligible),
                    i64::from(passkey.backup_state),
                    passkey.aaguid,
                    passkey.private_key_blob_id,
                    passkey.transports_json,
                    passkey.created_at,
                    passkey.updated_at,
                ],
            )
            .map_err(|err| storage_error_pub("写入 CXF 导入 Passkey 失败", err))?;
        }
        let audit = append_audit_event(
            &tx,
            "cxf_import",
            AUDIT_ACTOR,
            None,
            &json!({
                "accounts": totals.accounts_imported,
                "items": totals.items_imported,
                "passkeys": totals.passkeys_imported,
                "passwords": totals.passwords_imported,
                "totp": totals.totp_imported,
                "notes": totals.notes_imported,
                "custom_fields": totals.custom_fields_imported,
            }),
            now,
        )?;
        tx.commit()
            .map_err(|err| storage_error_pub("提交 CXF 导入事务失败", err))?;
        Ok((audit.seq, audit.entry_hash))
    })();

    match outcome {
        Ok((seq, hash)) => {
            totals.audit_seq = seq;
            totals.audit_entry_hash = hash;
            Ok(totals)
        }
        Err(err) => {
            tracker.cleanup();
            Err(err)
        }
    }
}
