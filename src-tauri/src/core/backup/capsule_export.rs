//! 防锁定便携导出与 `<300KB` 离线 HTML 胶囊导出器。
//!
//! 胶囊为冻结线缆协议：明文 JSON -> raw deflate -> Scrypt(32768/8/1) ->
//! XChaCha20-Poly1305(nonce, AAD = `anchor-vault-offline-capsule:v1`) ->
//! 单文件 HTML。加密口令只用于胶囊，落盘前不保留任何明文。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::core::backup::capsule_template::{
    capsule_script_sha256, verify_template, CAPSULE_PAYLOAD_MARKER, CAPSULE_SHELL_HTML,
};
use crate::core::crypto::{self, NONCE_LEN, SALT_LEN};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::base64_encode;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{CapsuleExcludedSensitiveCounts, PortableArchiveFormat};

pub const CAPSULE_AAD: &[u8] = b"anchor-vault-offline-capsule:v1";
pub const CAPSULE_SCRYPT_N: u32 = 32_768;
pub const CAPSULE_SCRYPT_R: u8 = 8;
pub const CAPSULE_SCRYPT_P: u8 = 1;
pub const CAPSULE_BUDGET_BYTES: usize = 300_000;
/// 与前端胶囊 JS `MAX_UNCOMPRESSED_BYTES` 精确一致（1 MiB）。
pub const CAPSULE_MAX_UNCOMPRESSED_BYTES: usize = 1_048_576;

static EXPORT_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicWriteFault {
    Write,
    Flush,
    Replace,
}

#[cfg(test)]
thread_local! {
    static TEST_ATOMIC_WRITE_FAULT: std::cell::Cell<Option<AtomicWriteFault>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn set_atomic_write_fault(fault: Option<AtomicWriteFault>) {
    TEST_ATOMIC_WRITE_FAULT.with(|flag| flag.set(fault));
}

#[cfg(test)]
fn take_atomic_write_fault(fault: AtomicWriteFault) -> bool {
    TEST_ATOMIC_WRITE_FAULT.with(|flag| {
        if flag.get() == Some(fault) {
            flag.set(None);
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
thread_local! {
    static TEST_LAST_CAPSULE_PLAINTEXT_LEN: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn last_capsule_plaintext_len() -> usize {
    TEST_LAST_CAPSULE_PLAINTEXT_LEN.with(std::cell::Cell::get)
}

#[derive(Debug, Clone)]
pub struct PortableExportOutcome {
    pub output_path: String,
    pub entity_count: u64,
    pub edge_count: u64,
    pub secret_fields_exported: u64,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
#[allow(clippy::too_many_arguments)]
pub struct CapsuleExportOutcome {
    pub output_path: String,
    pub size_bytes: u64,
    pub entity_count: u64,
    pub totp_included: bool,
    pub excluded: CapsuleExcludedSensitiveCounts,
    pub csp_script_sha256: String,
    pub allowed_fields_applied: Vec<String>,
    pub under_300kb_budget: bool,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsulePayloadMeta {
    pub exported_at_ms: i64,
    pub entity_count: u64,
    pub totp_included: bool,
}

struct TempExportGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempExportGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("创建输出目录 {} 失败: {err}", parent.display()))?;
    }
    let seq = EXPORT_SEQ.fetch_add(1, Ordering::SeqCst);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_string());
    let tmp = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut guard = TempExportGuard {
        path: tmp.clone(),
        armed: true,
    };
    {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| format!("创建临时导出文件失败: {err}"))?;
        #[cfg(test)]
        {
            if take_atomic_write_fault(AtomicWriteFault::Write) {
                return Err("故障注入：写入临时导出文件失败".to_string());
            }
        }
        file.write_all(bytes)
            .map_err(|err| format!("写入临时导出文件失败: {err}"))?;
        #[cfg(test)]
        {
            if take_atomic_write_fault(AtomicWriteFault::Flush) {
                return Err("故障注入：刷盘临时导出文件失败".to_string());
            }
        }
        file.sync_all()
            .map_err(|err| format!("刷盘临时导出文件失败: {err}"))?;
    }
    #[cfg(test)]
    {
        if take_atomic_write_fault(AtomicWriteFault::Replace) {
            return Err("故障注入：原子替换导出文件失败".to_string());
        }
    }
    crate::core::storage::envelope::replace_file_atomic_synced(&tmp, path)
        .map_err(|err| format!("原子替换导出文件失败: {err}"))?;
    guard.armed = false;
    Ok(())
}

fn neutralize_csv_cell(cell: &str) -> String {
    let dangerous = |ch: char| {
        matches!(
            ch,
            '=' | '+' | '-' | '@' | '\t' | '\r' | '\n' | '＝' | '＋' | '－' | '＠'
        )
    };
    let raw_first = cell.chars().next();
    let effective_first = cell
        .trim_start_matches(char::is_whitespace)
        .chars()
        .next();
    if raw_first.map(dangerous).unwrap_or(false)
        || effective_first.map(dangerous).unwrap_or(false)
    {
        format!("'{cell}")
    } else {
        cell.to_string()
    }
}

/// 判断键是否为冷块指针（B-B7：全部成员统一清洗）。
fn is_blob_pointer_key(key: &str) -> bool {
    key.ends_with("_ref")
        || key.ends_with("_refs")
        || key.ends_with("_blob")
        || matches!(key, "blob_id" | "cold_blob_id" | "cold_ref" | "secret_ref")
}

fn collect_blob_ids(value: &Value, out: &mut HashSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if matches!(key.as_str(), "blob_id" | "cold_blob_id") {
                    if let Value::String(text) = child {
                        out.insert(text.clone());
                    }
                }
                collect_blob_ids(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_blob_ids(item, out);
            }
        }
        _ => {}
    }
}

fn restricted_attribute_key(key: &str, include_totp: bool) -> bool {
    if key == "totp_secret_ref" {
        return !include_totp;
    }
    if key.starts_with("cookie") && (key.ends_with("_ref") || key.ends_with("_refs")) {
        return true;
    }
    matches!(
        key,
        "private_key_ref"
            | "ssh_private_key_ref"
            | "session_state_ref"
            | "storage_state_ref"
            | "backup_codes_ref"
            | "iam_credential_refs"
            | "mfa_recovery_refs"
    )
}

fn collect_json_blob_ids(
    db: &SqlCipherDb,
    table: &str,
    column: &str,
    out: &mut HashSet<String>,
) -> Result<(), String> {
    let sql = format!("SELECT {column} FROM {table};");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| format!("准备 {table}.{column} 受限冷块扫描失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行 {table}.{column} 受限冷块扫描失败: {err}"))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| format!("遍历 {table}.{column} 受限冷块扫描失败: {err}"))?
    {
        let raw: Option<String> = row
            .get(0)
            .map_err(|err| format!("读取 {table}.{column} 失败: {err}"))?;
        let Some(text) = raw else { continue };
        if text.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&text)
            .map_err(|err| format!("{table}.{column} JSON 解析失败: {err}"))?;
        collect_blob_ids(&value, out);
    }
    Ok(())
}

/// B-B5：从全库构建受限冷块 ID 黑名单（邮件/OTP/私钥/会话态/TOTP 等）。
fn collect_restricted_cold_blob_ids(
    db: &SqlCipherDb,
    include_totp: bool,
) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    for column in [
        "verification_code_ref_json",
        "raw_eml_ref_json",
        "body_text_ref_json",
        "sanitized_html_ref_json",
        "attachments_json",
    ] {
        collect_json_blob_ids(db, "mail_messages", column, &mut out)?;
    }
    collect_json_blob_ids(db, "mail_channels", "credential_ref_json", &mut out)?;

    let mut stmt = db
        .conn()
        .prepare("SELECT id, attributes_json FROM entities;")
        .map_err(|err| format!("准备实体受限冷块扫描失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行实体受限冷块扫描失败: {err}"))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| format!("遍历实体受限冷块扫描失败: {err}"))?
    {
        let raw: String = row
            .get(1)
            .map_err(|err| format!("读取 entities.attributes_json 失败: {err}"))?;
        let value: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("实体属性 JSON 解析失败: {err}"))?;
        if let Value::Object(map) = &value {
            for (key, child) in map {
                if restricted_attribute_key(key, include_totp) {
                    collect_blob_ids(child, &mut out);
                }
            }
        }
    }
    Ok(out)
}

/// B-B5：任何无法确认安全的冷块一律视为受限（fail-closed）。
fn capsule_ref_forbidden(
    db: &SqlCipherDb,
    cold: &ColdStore,
    restricted: &HashSet<String>,
    blob_id: &str,
) -> bool {
    if restricted.contains(blob_id) {
        return true;
    }
    if repo::cold_blob_is_mail_otp(db, blob_id).unwrap_or(true) {
        return true;
    }
    match repo::mail_blob_guard(db, blob_id) {
        Ok(Some(_)) | Err(_) => return true,
        Ok(None) => {}
    }
    match cold.open_salted_otp_value(blob_id) {
        Ok(Some(_)) | Err(_) => return true,
        Ok(None) => {}
    }
    cold.stat(blob_id).is_err()
}

fn bump_restricted_count(key: &str, counts: &mut CapsuleExcludedSensitiveCounts) {
    if key == "ssh_private_key_ref" || key == "private_key_ref" {
        counts.ssh_private_keys += 1;
    } else if key == "session_state_ref"
        || key == "storage_state_ref"
        || key.starts_with("cookie")
    {
        counts.session_states += 1;
    } else if key == "totp_secret_ref" {
        counts.totp_seeds_omitted += 1;
    } else {
        counts.other_restricted_blobs += 1;
    }
}

fn load_entity_group_names(db: &SqlCipherDb) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT eg.entity_id, g.name \
             FROM entity_groups eg \
             JOIN groups g ON g.id = eg.group_id \
             ORDER BY eg.entity_id, g.name;",
        )
        .map_err(|err| format!("准备实体分组查询失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行实体分组查询失败: {err}"))?;
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    while let Some(row) = rows.next().map_err(|err| err.to_string())? {
        let entity_id: String = row.get(0).map_err(|err| err.to_string())?;
        let group_name: String = row.get(1).map_err(|err| err.to_string())?;
        map.entry(entity_id).or_default().push(group_name);
    }
    Ok(map)
}

fn normalized_allowed_keys(allowed: &[String]) -> Option<HashSet<String>> {
    if allowed.is_empty() {
        return None;
    }
    let set = allowed
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            trimmed
                .strip_prefix("attributes.")
                .unwrap_or(trimmed)
                .to_string()
        })
        .filter(|value| !value.is_empty())
        .collect::<HashSet<_>>();
    if set.is_empty() {
        None
    } else {
        Some(set)
    }
}

fn is_capsule_secret_ref_exportable(key: &str) -> bool {
    matches!(
        key,
        "password_ref" | "username_ref" | "pan_ref" | "cvv_ref" | "full_uri_ref"
    )
}

fn field_label_for(key: &str) -> String {
    match key {
        "password_ref" => "password".to_string(),
        "username_ref" => "username".to_string(),
        "pan_ref" => "card_number".to_string(),
        "cvv_ref" => "cvv".to_string(),
        "full_uri_ref" => "full_uri".to_string(),
        other => other.to_string(),
    }
}

fn extract_subtitle(row: &EntityRow) -> Option<String> {
    let Value::Object(map) = &row.attributes else {
        return row.region_code.clone();
    };
    for key in [
        "handle",
        "address",
        "login_url",
        "host",
        "phone_number",
        "full_name",
        "brand",
        "last4",
        "provider",
        "fingerprint",
    ] {
        if let Some(Value::String(text)) = map.get(key) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    row.region_code.clone()
}

fn collect_capsule_fields_and_totp(
    db: &SqlCipherDb,
    row: &EntityRow,
    include_totp: bool,
    allowed_keys: Option<&HashSet<String>>,
    restricted: &HashSet<String>,
    cold: &ColdStore,
    preview_only: bool,
    counts: &mut CapsuleExcludedSensitiveCounts,
) -> (Vec<Value>, Option<String>) {
    let mut fields: Vec<Value> = Vec::new();
    let mut totp_secret: Option<String> = None;

    let Value::Object(map) = &row.attributes else {
        return (fields, None);
    };

    for (key, value) in map {
        if key == "kind" || value.is_null() {
            continue;
        }
        if key == "totp_secret_ref" {
            let allow_totp = allowed_keys
                .map(|set| set.contains("totp_secret_ref") || set.contains("totp_secret"))
                .unwrap_or(true);
            if include_totp && allow_totp {
                if let Some(blob_id) = extract_blob_id(value) {
                    if capsule_ref_forbidden(db, cold, restricted, blob_id) {
                        counts.totp_seeds_omitted += 1;
                        continue;
                    }
                    if preview_only {
                        if cold.stat(blob_id).is_ok() {
                            totp_secret = Some(String::new());
                        } else {
                            counts.totp_seeds_omitted += 1;
                        }
                    } else {
                        match cold.get(blob_id) {
                            Ok(bytes) => {
                                let text = Zeroizing::new(bytes);
                                if let Ok(secret) = std::str::from_utf8(text.as_slice()) {
                                    let trimmed = secret.trim();
                                    if !trimmed.is_empty() {
                                        totp_secret = Some(trimmed.to_string());
                                        continue;
                                    }
                                }
                                counts.totp_seeds_omitted += 1;
                            }
                            Err(_) => counts.totp_seeds_omitted += 1,
                        }
                    }
                } else {
                    counts.totp_seeds_omitted += 1;
                }
            } else {
                counts.totp_seeds_omitted += 1;
            }
            continue;
        }

        let is_ref = key.ends_with("_ref") || key.ends_with("_refs") || key.ends_with("_blob");
        if is_ref {
            let blob_refs = count_blob_refs(value).max(1) as u64;
            // B-B5：任何未放行的 `*_ref` 必须在分支出口前统一按 key 归类计数，
            // 确保 `ssh_private_key_ref` / `storage_state_ref` / `cookie*_ref` /
            // `backup_codes_ref` 不会因字段名未命中白名单而漏计。
            if !is_capsule_secret_ref_exportable(key) {
                for _ in 0..blob_refs {
                    bump_restricted_count(key, counts);
                }
                continue;
            }

            let allowed = allowed_keys
                .map(|set| {
                    set.contains(key.as_str())
                        || set.contains(key.strip_suffix("_ref").unwrap_or(key))
                })
                .unwrap_or(true);
            if !allowed {
                for _ in 0..blob_refs {
                    bump_restricted_count(key, counts);
                }
                continue;
            }
            if let Some(blob_id) = extract_blob_id(value) {
                if capsule_ref_forbidden(db, cold, restricted, blob_id) {
                    for _ in 0..blob_refs {
                        bump_restricted_count(key, counts);
                    }
                    continue;
                }
                if preview_only {
                    fields.push(json!({
                        "label": field_label_for(key),
                        "value": "",
                        "secret": true,
                    }));
                } else if let Ok(bytes) = cold.get(blob_id) {
                    let bytes = Zeroizing::new(bytes);
                    if let Ok(secret) = std::str::from_utf8(bytes.as_slice()) {
                        fields.push(json!({
                            "label": field_label_for(key),
                            "value": secret,
                            "secret": true,
                        }));
                    }
                }
            }
            continue;
        }

        if let Some(set) = allowed_keys {
            if !set.contains(key.as_str()) {
                continue;
            }
        }

        // 递归检查嵌套数组/对象（如 security_questions）避免把冷块指针或私钥混入字段。
        if count_blob_refs(value) > 0 {
            counts.other_restricted_blobs += count_blob_refs(value) as u64;
            continue;
        }

        let rendered = match value {
            Value::String(text) if !text.trim().is_empty() => Some(text.clone()),
            Value::Number(num) => Some(num.to_string()),
            Value::Bool(flag) => Some(flag.to_string()),
            Value::Array(items) if !items.is_empty() => {
                let parts = items
                    .iter()
                    .filter_map(|item| match item {
                        Value::String(text) if !text.trim().is_empty() => Some(text.clone()),
                        Value::Number(num) => Some(num.to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                (!parts.is_empty()).then(|| parts.join(", "))
            }
            _ => None,
        };
        if let Some(text) = rendered {
            fields.push(json!({
                "label": field_label_for(key),
                "value": text,
                "secret": false,
            }));
        }
    }

    (fields, totp_secret)
}

fn count_blob_refs(value: &Value) -> usize {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(key, child)| {
                if matches!(key.as_str(), "blob_id" | "cold_blob_id") {
                    1
                } else {
                    count_blob_refs(child)
                }
            })
            .sum(),
        Value::Array(items) => items.iter().map(count_blob_refs).sum(),
        _ => 0,
    }
}

fn extract_blob_id(value: &Value) -> Option<&str> {
    match value {
        Value::Object(map) => {
            for key in ["cold_blob_id", "blob_id"] {
                if let Some(Value::String(text)) = map.get(key) {
                    return Some(text);
                }
            }
            map.values().find_map(extract_blob_id)
        }
        Value::Array(items) => items.iter().find_map(extract_blob_id),
        _ => None,
    }
}

fn placeholders(count: usize) -> String {
    std::iter::repeat("?")
        .take(count)
        .collect::<Vec<_>>()
        .join(",")
}

struct EntityRow {
    id: String,
    entity_type: String,
    display_name: String,
    region_code: Option<String>,
    status: String,
    attributes: Value,
    tags: Vec<String>,
    archived_at: Option<i64>,
}

fn load_entities(
    db: &SqlCipherDb,
    group_ids: &[String],
    include_archived: bool,
) -> Result<Vec<EntityRow>, String> {
    let mut sql = String::from(
        "SELECT id, entity_type, display_name, region_code, status, attributes_json, \
                tags_json, archived_at FROM entities",
    );
    let mut clauses = Vec::new();
    if !include_archived {
        clauses.push("archived_at IS NULL".to_string());
    }
    if !group_ids.is_empty() {
        clauses.push(format!(
            "id IN (SELECT entity_id FROM entity_groups WHERE group_id IN ({}))",
            placeholders(group_ids.len())
        ));
    }
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY display_name, id;");

    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| format!("准备实体导出查询失败: {err}"))?;
    let params: Vec<rusqlite::types::Value> = group_ids
        .iter()
        .map(|value| rusqlite::types::Value::Text(value.clone()))
        .collect();
    let mut rows = stmt
        .query(rusqlite::params_from_iter(params.iter()))
        .map_err(|err| format!("执行实体导出查询失败: {err}"))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|err| err.to_string())? {
        let attributes_text: String = row.get(5).map_err(|err| err.to_string())?;
        let attributes: Value = serde_json::from_str(&attributes_text)
            .map_err(|err| format!("实体属性 JSON 解析失败: {err}"))?;
        let tags_text: String = row.get(6).map_err(|err| err.to_string())?;
        let tags: Vec<String> = serde_json::from_str(&tags_text).unwrap_or_default();
        out.push(EntityRow {
            id: row.get(0).map_err(|err| err.to_string())?,
            entity_type: row.get(1).map_err(|err| err.to_string())?,
            display_name: row.get(2).map_err(|err| err.to_string())?,
            region_code: row.get(3).map_err(|err| err.to_string())?,
            status: row.get(4).map_err(|err| err.to_string())?,
            attributes,
            tags,
            archived_at: row.get(7).map_err(|err| err.to_string())?,
        });
    }
    Ok(out)
}

fn load_edges(
    db: &SqlCipherDb,
    entity_ids: &HashSet<String>,
) -> Result<Vec<Value>, String> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, from_entity_id, to_entity_id, relation, group_id, \
                    first_seen_at, last_seen_at, metadata_json, created_at \
             FROM edges ORDER BY id;",
        )
        .map_err(|err| format!("准备边导出查询失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行边导出查询失败: {err}"))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|err| err.to_string())? {
        let from: String = row.get(1).map_err(|err| err.to_string())?;
        let to: String = row.get(2).map_err(|err| err.to_string())?;
        if !entity_ids.contains(&from) || !entity_ids.contains(&to) {
            continue;
        }
        let metadata_text: String = row.get(7).map_err(|err| err.to_string())?;
        let metadata: Value =
            serde_json::from_str(&metadata_text).unwrap_or(Value::Null);
        out.push(json!({
            "id": row.get::<_, String>(0).map_err(|err| err.to_string())?,
            "from_entity_id": from,
            "to_entity_id": to,
            "relation": row.get::<_, String>(3).map_err(|err| err.to_string())?,
            "group_id": row.get::<_, Option<String>>(4).map_err(|err| err.to_string())?,
            "first_seen_at": row.get::<_, Option<i64>>(5).map_err(|err| err.to_string())?,
            "last_seen_at": row.get::<_, Option<i64>>(6).map_err(|err| err.to_string())?,
            "metadata": metadata,
            "created_at": row.get::<_, i64>(8).map_err(|err| err.to_string())?,
        }));
    }
    Ok(out)
}

fn is_forbidden_mail_or_otp_key(key: &str) -> bool {
    matches!(
        key,
        "verification_code_ref"
            | "raw_eml_ref"
            | "body_text_ref"
            | "sanitized_html_ref"
            | "attachment_content_ref"
            | "attachments_ref"
    )
}

fn portable_plaintext_key(key: &str) -> String {
    match key {
        "pan_ref" => "card_number".to_string(),
        "private_key_ref" | "ssh_private_key_ref" => "ssh_private_key".to_string(),
        "iam_credential_refs" => "iam_credentials".to_string(),
        "mfa_recovery_refs" => "mfa_recoveries".to_string(),
        _ => {
            if let Some(stem) = key.strip_suffix("_refs") {
                format!("{stem}s")
            } else if let Some(stem) = key.strip_suffix("_ref") {
                stem.to_string()
            } else if let Some(stem) = key.strip_suffix("_blob") {
                stem.to_string()
            } else {
                key.to_string()
            }
        }
    }
}

fn decrypt_portable_blob(
    db: &SqlCipherDb,
    cold: &ColdStore,
    blob_id: &str,
) -> Result<Value, String> {
    if repo::cold_blob_is_mail_otp(db, blob_id).map_err(|err| err.to_string())? {
        return Err(format!("验证码冷块 {blob_id} 禁止导出"));
    }
    if let Some(guard) = repo::mail_blob_guard(db, blob_id).map_err(|err| err.to_string())? {
        return Err(format!(
            "只读邮件冷块 {blob_id} ({:?}) 禁止导出",
            guard.kind
        ));
    }
    if cold.open_salted_otp_value(blob_id)?.is_some() {
        return Err(format!("加盐验证码冷块 {blob_id} 禁止导出"));
    }
    let bytes = Zeroizing::new(cold.get(blob_id)?);
    match std::str::from_utf8(bytes.as_slice()) {
        Ok(text) => Ok(Value::String(text.to_string())),
        Err(_) => Ok(Value::String(format!(
            "base64:{}",
            base64_encode(bytes.as_slice())
        ))),
    }
}

fn resolve_portable_ref_value(
    db: &SqlCipherDb,
    cold: &ColdStore,
    val: &Value,
    secret_count: &mut u64,
) -> Result<Option<Value>, String> {
    match val {
        Value::Null => Ok(None),
        Value::Object(obj) => {
            if obj.get("kind").and_then(Value::as_str) == Some("verification_code") {
                return Err("验证码冷块指针禁止导出".to_string());
            }
            if let Some(blob_id) = extract_blob_id(val) {
                let decrypted = decrypt_portable_blob(db, cold, blob_id)?;
                *secret_count += 1;
                Ok(Some(decrypted))
            } else {
                Ok(None)
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if item.get("kind").and_then(Value::as_str) == Some("verification_code") {
                    return Err("验证码冷块指针禁止导出".to_string());
                }
                if let Some(blob_id) = extract_blob_id(item) {
                    let decrypted = decrypt_portable_blob(db, cold, blob_id)?;
                    *secret_count += 1;
                    out.push(decrypted);
                }
            }
            Ok(Some(Value::Array(out)))
        }
        _ => Ok(None),
    }
}

fn decrypt_secret_refs(
    db: &SqlCipherDb,
    cold: &ColdStore,
    value: &mut Value,
    secret_count: &mut u64,
) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            let mut ref_entries = Vec::new();
            for (key, mut child) in entries {
                if key.ends_with("_ref") || key.ends_with("_refs") || key.ends_with("_blob") {
                    ref_entries.push((key, child));
                } else {
                    decrypt_secret_refs(db, cold, &mut child, secret_count)?;
                    map.insert(key, child);
                }
            }
            for (key, child) in ref_entries {
                if is_forbidden_mail_or_otp_key(&key) {
                    return Err(format!("只读邮件/OTP 字段 {key} 禁止导出"));
                }
                if let Some(decrypted) =
                    resolve_portable_ref_value(db, cold, &child, secret_count)?
                {
                    map.insert(portable_plaintext_key(&key), decrypted);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                decrypt_secret_refs(db, cold, item, secret_count)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn entity_json(
    db: &SqlCipherDb,
    cold: &ColdStore,
    row: &EntityRow,
    include_secrets: bool,
    secret_count: &mut u64,
) -> Result<Value, String> {
    let mut attributes = row.attributes.clone();
    if !include_secrets {
        strip_secret_refs(&mut attributes);
    } else {
        decrypt_secret_refs(db, cold, &mut attributes, secret_count)?;
    }
    Ok(json!({
        "id": row.id,
        "entity_type": row.entity_type,
        "display_name": row.display_name,
        "region_code": row.region_code,
        "status": row.status,
        "tags": row.tags,
        "archived_at": row.archived_at,
        "attributes": attributes,
    }))
}

fn strip_secret_refs(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if is_blob_pointer_key(&key) {
                    map.remove(&key);
                } else if let Some(child) = map.get_mut(&key) {
                    strip_secret_refs(child);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_secret_refs(item);
            }
        }
        Value::String(text) => {
            if text.contains("cold://") || text.contains("cold_blob_id=") {
                *text = "[redacted-cold-pointer]".to_string();
            }
        }
        _ => {}
    }
}

fn csv_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => neutralize_csv_cell(text),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => neutralize_csv_cell(&number.to_string()),
        other => neutralize_csv_cell(&other.to_string()),
    }
}

fn build_csv(entities: &[Value]) -> Result<Vec<u8>, String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer
        .write_record([
            "id",
            "entity_type",
            "display_name",
            "region_code",
            "status",
            "tags",
            "archived_at",
            "attributes_json",
        ])
        .map_err(|err| format!("写入 CSV 表头失败: {err}"))?;
    for entity in entities {
        let tags = entity
            .get("tags")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(neutralize_csv_cell)
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .unwrap_or_default();
        let row = [
            csv_cell(entity.get("id").unwrap_or(&Value::Null)),
            csv_cell(entity.get("entity_type").unwrap_or(&Value::Null)),
            csv_cell(entity.get("display_name").unwrap_or(&Value::Null)),
            csv_cell(entity.get("region_code").unwrap_or(&Value::Null)),
            csv_cell(entity.get("status").unwrap_or(&Value::Null)),
            tags,
            csv_cell(entity.get("archived_at").unwrap_or(&Value::Null)),
            csv_cell(entity.get("attributes").unwrap_or(&Value::Null)),
        ];
        writer
            .write_record(row)
            .map_err(|err| format!("写入 CSV 行失败: {err}"))?;
    }
    writer
        .into_inner()
        .map_err(|err| format!("完成 CSV 写入失败: {err}"))
}

#[allow(clippy::too_many_arguments)]
pub fn export_portable_archive(
    db: &SqlCipherDb,
    cold: &ColdStore,
    output_path: &Path,
    format: PortableArchiveFormat,
    include_secrets: bool,
    include_archived: bool,
    group_ids: &[String],
    now_ms: i64,
) -> Result<PortableExportOutcome, String> {
    let rows = load_entities(db, group_ids, include_archived)?;
    let entity_ids: HashSet<String> = rows.iter().map(|row| row.id.clone()).collect();
    let mut edges = load_edges(db, &entity_ids)?;
    if !include_secrets {
        for edge in &mut edges {
            if let Some(metadata) = edge.get_mut("metadata") {
                strip_secret_refs(metadata);
            }
            strip_secret_refs(edge);
        }
    }

    let mut secret_count = 0u64;
    let mut entities = Vec::with_capacity(rows.len());
    for row in &rows {
        entities.push(entity_json(
            db,
            cold,
            row,
            include_secrets,
            &mut secret_count,
        )?);
    }

    let bundle = json!({
        "format": "anchor-vault-portable-json",
        "v": 1,
        "exported_at_ms": now_ms,
        "entities": entities,
        "edges": edges,
    });
    let bundle_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&bundle)
            .map_err(|err| format!("序列化便携 JSON 失败: {err}"))?,
    );
    let csv_bytes = Zeroizing::new(build_csv(&entities)?);

    let bytes = Zeroizing::new(match format {
        PortableArchiveFormat::JsonBundle => bundle_bytes.to_vec(),
        PortableArchiveFormat::CsvTable => csv_bytes.to_vec(),
        PortableArchiveFormat::ZipArchive => {
            let mut buffer = Vec::new();
            {
                let cursor = std::io::Cursor::new(&mut buffer);
                let mut zip = ZipWriter::new(cursor);
                let options = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zip.start_file("entities.json", options)
                    .map_err(|err| format!("创建 ZIP 实体 JSON 失败: {err}"))?;
                zip.write_all(bundle_bytes.as_slice())
                    .map_err(|err| format!("写入 ZIP 实体 JSON 失败: {err}"))?;
                zip.start_file("entities.csv", options)
                    .map_err(|err| format!("创建 ZIP 实体 CSV 失败: {err}"))?;
                zip.write_all(csv_bytes.as_slice())
                    .map_err(|err| format!("写入 ZIP 实体 CSV 失败: {err}"))?;
                zip.start_file("edges.json", options)
                    .map_err(|err| format!("创建 ZIP 边 JSON 失败: {err}"))?;
                zip.write_all(
                    serde_json::to_string_pretty(&edges)
                        .map_err(|err| format!("序列化边 JSON 失败: {err}"))?
                        .as_bytes(),
                )
                .map_err(|err| format!("写入 ZIP 边 JSON 失败: {err}"))?;
                zip.finish()
                    .map_err(|err| format!("完成 ZIP 打包失败: {err}"))?;
            }
            buffer
        }
    });

    atomic_write(output_path, bytes.as_slice())?;
    Ok(PortableExportOutcome {
        output_path: output_path.to_string_lossy().into_owned(),
        entity_count: rows.len() as u64,
        edge_count: edges.len() as u64,
        secret_fields_exported: secret_count,
        size_bytes: bytes.len() as u64,
        sha256: crypto::hex_encode(&Sha256::digest(bytes.as_slice())),
    })
}



/// 冻结线缆协议：明文 -> raw deflate -> Scrypt -> XChaCha20-Poly1305。
pub fn seal_capsule_payload(
    plaintext: &[u8],
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    meta: CapsulePayloadMeta,
) -> Result<String, String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(plaintext)
        .map_err(|err| format!("胶囊 raw deflate 失败: {err}"))?;
    let deflated = encoder
        .finish()
        .map_err(|err| format!("完成胶囊压缩失败: {err}"))?;

    let key = crypto::derive_capsule_scrypt_key(passphrase, salt)
        .map_err(|err| format!("胶囊 Scrypt 派生失败: {err}"))?;
    let ciphertext = crypto::seal_with_nonce(&key, CAPSULE_AAD, nonce, &deflated)
        .map_err(|err| format!("胶囊加密失败: {err}"))?;

    let payload = json!({
        "v": 1,
        "kdf": "scrypt",
        "n": CAPSULE_SCRYPT_N,
        "r": CAPSULE_SCRYPT_R,
        "p": CAPSULE_SCRYPT_P,
        "salt_b64": base64_encode(salt),
        "nonce_b64": base64_encode(nonce),
        "aad": "anchor-vault-offline-capsule:v1",
        "ct_b64": base64_encode(&ciphertext),
        "meta": {
            "exported_at_ms": meta.exported_at_ms,
            "entity_count": meta.entity_count,
            "totp_included": meta.totp_included,
        },
    });
    serde_json::to_string(&payload)
        .map_err(|err| format!("序列化胶囊载荷失败: {err}"))
}

/// 固定向量测试与未来前端实现共用的解包器。
#[allow(dead_code)]
pub fn open_capsule_payload(payload_json: &str, passphrase: &str) -> Result<Vec<u8>, String> {
    let value: Value = serde_json::from_str(payload_json)
        .map_err(|err| format!("胶囊载荷 JSON 解析失败: {err}"))?;
    let kdf = value
        .get("kdf")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if kdf != "scrypt" {
        return Err(format!("不支持的胶囊 KDF: {kdf}"));
    }
    let n = value.get("n").and_then(Value::as_u64).unwrap_or(0);
    let r = value.get("r").and_then(Value::as_u64).unwrap_or(0);
    let p = value.get("p").and_then(Value::as_u64).unwrap_or(0);
    if n != CAPSULE_SCRYPT_N as u64
        || r != CAPSULE_SCRYPT_R as u64
        || p != CAPSULE_SCRYPT_P as u64
    {
        return Err("胶囊 Scrypt 参数与冻结协议不一致".to_string());
    }
    let salt_text = value
        .get("salt_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| "胶囊载荷缺少 salt_b64".to_string())?;
    let nonce_text = value
        .get("nonce_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| "胶囊载荷缺少 nonce_b64".to_string())?;
    let ct_text = value
        .get("ct_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| "胶囊载荷缺少 ct_b64".to_string())?;
    let salt_bytes = decode_fixed_base64::<SALT_LEN>(salt_text, "salt_b64")?;
    let nonce = decode_fixed_base64::<NONCE_LEN>(nonce_text, "nonce_b64")?;
    let ciphertext = crate::core::storage::envelope::base64_decode(ct_text)
        .map_err(|err| format!("胶囊 ct_b64 解码失败: {err}"))?;
    let key = crypto::derive_capsule_scrypt_key(passphrase, &salt_bytes)
        .map_err(|err| format!("胶囊 Scrypt 派生失败: {err}"))?;
    let deflated = crypto::open_with_nonce(&key, CAPSULE_AAD, &nonce, &ciphertext)
        .map_err(|err| format!("胶囊解密失败: {err}"))?;
    let mut decoder = DeflateDecoder::new(deflated.as_slice());
    let mut plaintext = Vec::new();
    decoder
        .read_to_end(&mut plaintext)
        .map_err(|err| format!("胶囊 raw inflate 失败: {err}"))?;
    Ok(plaintext)
}

#[allow(dead_code)]
fn decode_fixed_base64<const N: usize>(
    text: &str,
    label: &str,
) -> Result<[u8; N], String> {
    let bytes = crate::core::storage::envelope::base64_decode(text)
        .map_err(|err| format!("胶囊 {label} 解码失败: {err}"))?;
    if bytes.len() != N {
        return Err(format!("胶囊 {label} 长度非法: {}", bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// 转义 `<` / `>` / `&`，彻底杜绝 `</script>` 提前闭合。
pub fn escape_capsule_payload(payload_json: &str) -> String {
    let mut out = String::with_capacity(payload_json.len());
    for ch in payload_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            other => out.push(other),
        }
    }
    out
}

pub fn build_capsule_html(payload_json: &str) -> Result<String, String> {
    verify_template(CAPSULE_SHELL_HTML)?;
    let escaped = escape_capsule_payload(payload_json);
    let marker_count = CAPSULE_SHELL_HTML.matches(CAPSULE_PAYLOAD_MARKER).count();
    if marker_count != 1 {
        return Err(format!(
            "胶囊模板载荷占位符数量异常: {marker_count}"
        ));
    }
    let html = CAPSULE_SHELL_HTML.replace(CAPSULE_PAYLOAD_MARKER, &escaped);
    Ok(html)
}

fn capsule_excluded_counts(
    db: &SqlCipherDb,
    group_ids: &[String],
) -> Result<(u64, u64), String> {
    let (sql, params): (String, Vec<rusqlite::types::Value>) = if group_ids.is_empty() {
        (
            "SELECT COUNT(*), \
                    COALESCE(SUM(CASE WHEN verification_code_ref_json IS NOT NULL THEN 1 ELSE 0 END), 0) \
             FROM mail_messages;"
                .to_string(),
            Vec::new(),
        )
    } else {
        (
            format!(
                "SELECT COUNT(*), \
                        COALESCE(SUM(CASE WHEN verification_code_ref_json IS NOT NULL THEN 1 ELSE 0 END), 0) \
                 FROM mail_messages WHERE mailbox_entity_id IN \
                 (SELECT entity_id FROM entity_groups WHERE group_id IN ({}));",
                placeholders(group_ids.len())
            ),
            group_ids
                .iter()
                .map(|value| rusqlite::types::Value::Text(value.clone()))
                .collect(),
        )
    };
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| format!("准备邮件敏感计数失败: {err}"))?;
    let (messages, otp) = stmt
        .query_row(rusqlite::params_from_iter(params.iter()), |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|err| format!("统计邮件敏感计数失败: {err}"))?;
    Ok((messages.max(0) as u64, otp.max(0) as u64))
}

#[allow(clippy::too_many_arguments)]
pub fn export_offline_capsule(
    db: &SqlCipherDb,
    cold: &ColdStore,
    output_path: &Path,
    capsule_passphrase: &str,
    include_totp_seeds: bool,
    allowed_fields_preview: &[String],
    group_ids: &[String],
    preview_only: bool,
    now_ms: i64,
) -> Result<CapsuleExportOutcome, String> {
    if capsule_passphrase.trim().is_empty() {
        return Err("胶囊口令不得为空".to_string());
    }
    let csp_script_sha256 = capsule_script_sha256(CAPSULE_SHELL_HTML)?;
    let rows = load_entities(db, group_ids, false)?;
    let groups_by_entity = load_entity_group_names(db)?;
    let allowed_keys = normalized_allowed_keys(allowed_fields_preview);
    let restricted = collect_restricted_cold_blob_ids(db, include_totp_seeds)?;
    let (mail_messages, mail_otp_codes) = capsule_excluded_counts(db, group_ids)?;
    let mut excluded = CapsuleExcludedSensitiveCounts {
        mail_messages,
        mail_otp_codes,
        ..CapsuleExcludedSensitiveCounts::default()
    };

    let mut items = Vec::with_capacity(rows.len());
    let mut any_totp = false;
    for row in &rows {
        let mut entity_counts = CapsuleExcludedSensitiveCounts::default();
        let (fields, totp) = collect_capsule_fields_and_totp(
            db,
            row,
            include_totp_seeds,
            allowed_keys.as_ref(),
            &restricted,
            cold,
            preview_only,
            &mut entity_counts,
        );
        excluded.ssh_private_keys += entity_counts.ssh_private_keys;
        excluded.session_states += entity_counts.session_states;
        excluded.totp_seeds_omitted += entity_counts.totp_seeds_omitted;
        excluded.other_restricted_blobs += entity_counts.other_restricted_blobs;

        let group_names = groups_by_entity
            .get(&row.id)
            .cloned()
            .unwrap_or_default();
        let totp_field = match totp {
            Some(secret) => {
                any_totp = true;
                Value::String(secret)
            }
            None => Value::Null,
        };
        items.push(json!({
            "id": row.id,
            "kind": row.entity_type,
            "title": row.display_name,
            "subtitle": extract_subtitle(row),
            "group_names": group_names,
            "fields": fields,
            "totp_secret": totp_field,
            "totp_digits": 6,
            "totp_period": 30,
        }));
    }
    let totp_included = include_totp_seeds && any_totp;

    if preview_only {
        return Ok(CapsuleExportOutcome {
            output_path: output_path.to_string_lossy().into_owned(),
            size_bytes: 0,
            entity_count: rows.len() as u64,
            totp_included,
            excluded,
            csp_script_sha256,
            allowed_fields_applied: allowed_fields_preview.to_vec(),
            under_300kb_budget: false,
        });
    }

    let plaintext = json!({
        "v": 1,
        "exported_at_ms": now_ms,
        "vault_label": "Anchor Vault",
        "totp_included": totp_included,
        "items": items,
    });
    let plaintext_bytes = Zeroizing::new(
        serde_json::to_vec(&plaintext).map_err(|err| format!("序列化胶囊明文失败: {err}"))?,
    );
    #[cfg(test)]
    TEST_LAST_CAPSULE_PLAINTEXT_LEN.with(|len| len.set(plaintext_bytes.len()));
    if plaintext_bytes.len() > CAPSULE_MAX_UNCOMPRESSED_BYTES {
        return Err(format!(
            "胶囊明文 {} 字节超过 1 MiB 上限，拒绝导出",
            plaintext_bytes.len()
        ));
    }

    let salt = crypto::random_bytes::<SALT_LEN>()
        .map_err(|err| format!("胶囊盐随机源不可用: {err}"))?;
    let nonce = crypto::random_bytes::<NONCE_LEN>()
        .map_err(|err| format!("胶囊 nonce 随机源不可用: {err}"))?;
    let payload = seal_capsule_payload(
        plaintext_bytes.as_slice(),
        capsule_passphrase,
        &salt,
        &nonce,
        CapsulePayloadMeta {
            exported_at_ms: now_ms,
            entity_count: rows.len() as u64,
            totp_included,
        },
    )?;
    let html = build_capsule_html(&payload)?;
    if html.as_bytes().len() >= CAPSULE_BUDGET_BYTES {
        return Err(format!(
            "离线胶囊 {} 字节，超过 300000 字节预算，已拒绝落盘",
            html.as_bytes().len()
        ));
    }
    atomic_write(output_path, html.as_bytes())?;
    Ok(CapsuleExportOutcome {
        output_path: output_path.to_string_lossy().into_owned(),
        size_bytes: html.as_bytes().len() as u64,
        entity_count: rows.len() as u64,
        totp_included,
        excluded,
        csp_script_sha256,
        allowed_fields_applied: allowed_fields_preview.to_vec(),
        under_300kb_budget: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup_store(tag: &str) -> (TempDirGuard, SqlCipherDb, ColdStore) {
        let seq = TEST_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "av_capsule_export_{tag}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x41u8; 32]).unwrap();
        db.initialize().unwrap();
        let cold = ColdStore::new(&dir, [0x42u8; 32]).unwrap();
        (TempDirGuard(dir), db, cold)
    }

    fn insert_test_entity(
        db: &SqlCipherDb,
        id: &str,
        entity_type: &str,
        display_name: &str,
        attributes_json: &str,
    ) {
        db.conn()
            .execute(
                "INSERT INTO entities \
                 (id, entity_type, display_name, status, attributes_json, tags_json, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, 'normal', ?4, ?5, 1000, 1000);",
                rusqlite::params![
                    id,
                    entity_type,
                    display_name,
                    attributes_json,
                    serde_json::json!(["=tag1", "ok"]).to_string(),
                ],
            )
            .unwrap();
    }

    #[test]
    fn portable_export_without_secrets_strips_refs_and_returns_zero() {
        let (guard, db, cold) = setup_store("no_secrets");
        let pwd = cold.put(b"p@ss-no-export", None).unwrap().blob_id;
        let totp = cold.put(b"JBSWY3DPEHPK3PXP", None).unwrap().blob_id;
        let pan = cold.put(b"4111111111111234", None).unwrap().blob_id;
        let cvv = cold.put(b"999", None).unwrap().blob_id;

        insert_test_entity(
            &db,
            "ent_acct",
            "platform_account",
            "GitHub",
            &serde_json::json!({
                "kind": "platform_account",
                "platform_name": "GitHub",
                "service_type": "dev_ops",
                "handle": "alice",
                "password_ref": {"kind": "password", "cold_blob_id": pwd},
                "totp_secret_ref": {"kind": "totp_secret", "cold_blob_id": totp}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_card",
            "card",
            "Main Card",
            &serde_json::json!({
                "kind": "card",
                "brand": "visa",
                "last4": "1234",
                "billing_address_id": "addr_1",
                "pan_ref": {"kind": "pan", "cold_blob_id": pan},
                "cvv_ref": {"kind": "cvv", "cold_blob_id": cvv}
            })
            .to_string(),
        );

        let json_out = guard.0.join("no_secrets.json");
        let outcome = export_portable_archive(
            &db,
            &cold,
            &json_out,
            PortableArchiveFormat::JsonBundle,
            false,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap();

        assert_eq!(outcome.entity_count, 2);
        assert_eq!(
            outcome.secret_fields_exported, 0,
            "include_secrets=false 时 secret_fields_exported 必须为 0"
        );
        let text = fs::read_to_string(&json_out).unwrap();
        assert!(!text.contains("password_ref"));
        assert!(!text.contains("totp_secret_ref"));
        assert!(!text.contains("pan_ref"));
        assert!(!text.contains("cvv_ref"));
        assert!(!text.contains("cold_blob_id"));
        assert!(!text.contains("p@ss-no-export"));
        assert!(!text.contains("4111111111111234"));
    }

    #[test]
    fn portable_export_with_secrets_decrypts_all_entity_secrets_and_neutralizes_csv() {
        let (guard, db, cold) = setup_store("with_secrets");
        let pwd = cold.put(b"s3cr3t-pwd!", None).unwrap().blob_id;
        let user = cold.put(b"proxy-user", None).unwrap().blob_id;
        let uri = cold.put(b"socks5://proxy-user:s3cr3t@10.0.0.1:1080", None).unwrap().blob_id;
        let pan = cold.put(b"4111111111119876", None).unwrap().blob_id;
        let cvv = cold.put(b"321", None).unwrap().blob_id;
        let totp = cold.put(b"GEZDGNBVGY3TQOJQ", None).unwrap().blob_id;
        let codes = cold.put(b"code-1\ncode-2", None).unwrap().blob_id;
        let ssh = cold.put(b"-----BEGIN OPENSSH PRIVATE KEY-----", None).unwrap().blob_id;
        let ans = cold.put(b"blue-whale", None).unwrap().blob_id;

        insert_test_entity(
            &db,
            "ent_acct",
            "platform_account",
            "=CMD()",
            &serde_json::json!({
                "kind": "platform_account",
                "platform_name": "GitHub",
                "service_type": "dev_ops",
                "handle": "alice@example.com",
                "password_ref": {"kind": "password", "cold_blob_id": pwd},
                "totp_secret_ref": {"kind": "totp_secret", "cold_blob_id": totp},
                "backup_codes_ref": {"kind": "backup_codes", "cold_blob_id": codes},
                "security_questions": [
                    {"question": "Pet?", "answer_ref": {"kind": "security_answer", "cold_blob_id": ans}}
                ]
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_card",
            "card",
            "+SUM(1,2)",
            &serde_json::json!({
                "kind": "card",
                "brand": "visa",
                "last4": "9876",
                "billing_address_id": "addr_1",
                "pan_ref": {"kind": "pan", "cold_blob_id": pan},
                "cvv_ref": {"kind": "cvv", "cold_blob_id": cvv}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_proxy",
            "proxy_node",
            "-1+1",
            &serde_json::json!({
                "kind": "proxy_node",
                "name": "US Proxy",
                "protocol": "socks5",
                "username_ref": {"kind": "password", "cold_blob_id": user},
                "full_uri_ref": {"kind": "password", "cold_blob_id": uri}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_ssh",
            "ssh_key",
            "@evil",
            &serde_json::json!({
                "kind": "ssh_key",
                "algorithm": "ed25519",
                "public_key": "ssh-ed25519 AAAA",
                "fingerprint": "SHA256:xyz",
                "private_key_ref": {"kind": "private_key", "cold_blob_id": ssh}
            })
            .to_string(),
        );

        let json_out = guard.0.join("with_secrets.json");
        let json_res = export_portable_archive(
            &db,
            &cold,
            &json_out,
            PortableArchiveFormat::JsonBundle,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap();

        assert_eq!(json_res.entity_count, 4);
        assert_eq!(json_res.secret_fields_exported, 9);

        let bundle: Value = serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
        let ents = bundle["entities"].as_array().unwrap();
        let acct = ents.iter().find(|e| e["id"] == "ent_acct").unwrap();
        assert_eq!(acct["attributes"]["password"], "s3cr3t-pwd!");
        assert_eq!(acct["attributes"]["totp_secret"], "GEZDGNBVGY3TQOJQ");
        assert_eq!(acct["attributes"]["backup_codes"], "code-1\ncode-2");
        assert_eq!(acct["attributes"]["security_questions"][0]["answer"], "blue-whale");
        assert!(acct["attributes"].get("password_ref").is_none());

        let card = ents.iter().find(|e| e["id"] == "ent_card").unwrap();
        assert_eq!(card["attributes"]["card_number"], "4111111111119876");
        assert_eq!(card["attributes"]["cvv"], "321");
        assert!(card["attributes"].get("pan_ref").is_none());

        let proxy = ents.iter().find(|e| e["id"] == "ent_proxy").unwrap();
        assert_eq!(proxy["attributes"]["username"], "proxy-user");
        assert_eq!(
            proxy["attributes"]["full_uri"],
            "socks5://proxy-user:s3cr3t@10.0.0.1:1080"
        );

        let ssh_ent = ents.iter().find(|e| e["id"] == "ent_ssh").unwrap();
        assert_eq!(
            ssh_ent["attributes"]["ssh_private_key"],
            "-----BEGIN OPENSSH PRIVATE KEY-----"
        );
        assert!(ssh_ent["attributes"].get("private_key_ref").is_none());

        let csv_out = guard.0.join("with_secrets.csv");
        let csv_res = export_portable_archive(
            &db,
            &cold,
            &csv_out,
            PortableArchiveFormat::CsvTable,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(csv_res.secret_fields_exported, 9);
        let csv_text = fs::read_to_string(&csv_out).unwrap();
        assert!(csv_text.contains("'=CMD()"));
        assert!(csv_text.contains("'+SUM(1,2)"));
        assert!(csv_text.contains("'-1+1"));
        assert!(csv_text.contains("'@evil"));
        assert!(csv_text.contains("'=tag1|ok"));
        assert!(csv_text.contains("s3cr3t-pwd!"));
        assert!(csv_text.contains("4111111111119876"));

        let zip_out = guard.0.join("with_secrets.zip");
        let zip_res = export_portable_archive(
            &db,
            &cold,
            &zip_out,
            PortableArchiveFormat::ZipArchive,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(zip_res.secret_fields_exported, 9);
        assert!(zip_res.size_bytes > 0);
    }

    #[test]
    fn portable_export_rejects_mail_body_and_otp_cold_blobs() {
        let (guard, db, cold) = setup_store("reject_mail_otp");
        let mail_body = cold.put(b"Secret mail body content", None).unwrap().blob_id;
        let otp_blob = cold
            .put_salted_otp("msg_otp_1", "654321")
            .unwrap()
            .0
            .blob_id;

        insert_test_entity(
            &db,
            "ent_mail_box",
            "email",
            "Mailbox",
            "{\"kind\":\"email\",\"address\":\"m@example.com\"}",
        );
        db.conn()
            .execute(
                "INSERT INTO mail_messages \
                 (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, \
                  verification_code_ref_json, body_text_ref_json, link_status, created_at) \
                 VALUES ('msg_otp_1', 'ent_mail_box', 'uid-1', 'OTP', 1, 'verification_code', ?1, ?2, 'linked', 1);",
                rusqlite::params![
                    serde_json::json!({"kind": "verification_code", "cold_blob_id": otp_blob}).to_string(),
                    serde_json::json!({"cold_blob_id": mail_body}).to_string(),
                ],
            )
            .unwrap();

        // 正常实体与邮件表并存时导出不受阻
        let ok_out = guard.0.join("ok.json");
        let ok_res = export_portable_archive(
            &db,
            &cold,
            &ok_out,
            PortableArchiveFormat::JsonBundle,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(ok_res.secret_fields_exported, 0);
        let ok_text = fs::read_to_string(&ok_out).unwrap();
        assert!(!ok_text.contains("Secret mail body content"));
        assert!(!ok_text.contains("654321"));

        // 若实体非法挂接只读邮件正文冷块，导出必须硬拒且不落盘
        insert_test_entity(
            &db,
            "ent_sneaky_body",
            "platform_account",
            "Sneaky",
            &serde_json::json!({
                "kind": "platform_account",
                "platform_name": "Evil",
                "service_type": "dev_ops",
                "password_ref": {"kind": "password", "cold_blob_id": mail_body}
            })
            .to_string(),
        );
        let blocked_out = guard.0.join("blocked.json");
        let err = export_portable_archive(
            &db,
            &cold,
            &blocked_out,
            PortableArchiveFormat::JsonBundle,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap_err();
        assert!(err.contains("禁止导出"));
        assert!(!blocked_out.exists());

        // 若实体非法挂接加盐 OTP 冷块，同样必须硬拒且不落盘
        db.conn()
            .execute(
                "UPDATE entities SET attributes_json = ?1 WHERE id = 'ent_sneaky_body';",
                rusqlite::params![serde_json::json!({
                    "kind": "platform_account",
                    "platform_name": "Evil",
                    "service_type": "dev_ops",
                    "password_ref": {"kind": "password", "cold_blob_id": otp_blob}
                })
                .to_string()],
            )
            .unwrap();
        let err_otp = export_portable_archive(
            &db,
            &cold,
            &blocked_out,
            PortableArchiveFormat::JsonBundle,
            true,
            true,
            &[],
            1_700_000_000_000,
        )
        .unwrap_err();
        assert!(err_otp.contains("禁止导出"));
        assert!(!blocked_out.exists());
    }

    #[test]
    fn csv_neutralization_handles_leading_whitespace_newlines_and_fullwidth() {
        for dangerous in [
            "=1+1",
            "+1",
            "-1",
            "@cmd",
            "\t=1+1",
            "\r=1+1",
            "\n=1+1",
            " \u{00A0}=1+1",
            "\u{3000}\u{3000}＝1+1",
            "＋1",
            "－1",
            "＠cmd",
        ] {
            assert!(
                neutralize_csv_cell(dangerous).starts_with('\''),
                "危险单元格必须前置单引号: {dangerous:?}"
            );
        }
        assert_eq!(neutralize_csv_cell("safe value"), "safe value");
        assert_eq!(neutralize_csv_cell("   safe"), "   safe");
    }

    #[test]
    fn strip_secret_refs_removes_legacy_and_structured_pointers() {
        let mut value = json!({
            "blob_id": "a".repeat(64),
            "cold_blob_id": "b".repeat(64),
            "nested": {
                "private_key_ref": {"cold_blob_id": "c".repeat(64)},
                "list": [{"name": "x", "storage_state_ref": "cold://d"}],
                "legacy_blob": "e".repeat(64),
                "note": "see cold://f for details",
                "keep": "ok",
            }
        });
        strip_secret_refs(&mut value);
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("\"blob_id\""));
        assert!(!text.contains("\"cold_blob_id\""));
        assert!(!text.contains("private_key_ref"));
        assert!(!text.contains("storage_state_ref"));
        assert!(!text.contains("legacy_blob"));
        assert!(!text.contains("cold://"));
        assert!(text.contains("redacted-cold-pointer"));
        assert!(text.contains("\"keep\":\"ok\""));
    }

    #[test]
    fn capsule_rejects_plaintext_over_one_mib_before_writing() {
        let (guard, db, cold) = setup_store("over-1mib");
        let big = "x".repeat(1_100_000);
        insert_test_entity(
            &db,
            "ent_big_capsule",
            "email",
            "Big Capsule",
            &format!("{{\"kind\":\"email\",\"address\":\"big@example.com\",\"notes\":\"{big}\"}}"),
        );
        let out = guard.0.join("over-1mib.html");
        let err = export_offline_capsule(
            &db,
            &cold,
            &out,
            "capsule-pass",
            false,
            &[],
            &[],
            false,
            1,
        )
        .unwrap_err();
        assert!(err.contains("1 MiB"), "unexpected error: {err}");
        assert!(!out.exists());
    }

    #[test]
    fn portable_edges_metadata_is_stripped_without_secrets() {
        let (guard, db, cold) = setup_store("edge-metadata");
        insert_test_entity(
            &db,
            "ent_from",
            "email",
            "From",
            "{\"kind\":\"email\",\"address\":\"from@example.com\"}",
        );
        insert_test_entity(
            &db,
            "ent_to",
            "platform_account",
            "To",
            "{\"kind\":\"platform_account\",\"platform_name\":\"Cloud\"}",
        );
        db.conn()
            .execute(
                "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, metadata_json, created_at) \
                 VALUES ('edge_meta', 'ent_from', 'ent_to', 'registered_with', ?1, 1);",
                rusqlite::params![json!({
                    "cold_blob_id": "c".repeat(64),
                    "private_key_ref": {"blob_id": "d".repeat(64)},
                    "note": "cold://e",
                    "safe": 1
                })
                .to_string()],
            )
            .unwrap();

        let out = guard.0.join("edges.json");
        export_portable_archive(
            &db,
            &cold,
            &out,
            PortableArchiveFormat::JsonBundle,
            false,
            true,
            &[],
            1,
        )
        .unwrap();
        let text = fs::read_to_string(&out).unwrap();
        assert!(!text.contains("cold_blob_id"));
        assert!(!text.contains("private_key_ref"));
        assert!(!text.contains("\"blob_id\""));
        assert!(!text.contains("cold://"));
        assert!(text.contains("redacted-cold-pointer"));
    }

    fn capsule_payload_from_html(html: &str) -> String {
        let marker = "type=\"application/json\">";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find("</script>").unwrap() + start;
        html[start..end].to_string()
    }

    fn pseudo_random_text(len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(ALPHABET[(state as usize) % ALPHABET.len()] as char);
        }
        out
    }

    /// B-B5/B-B6：5 类受限块即使被允许字段别名引用也绝不出现在胶囊中，
    /// 且 excluded 计数按 key 精确归类。
    #[test]
    fn capsule_excludes_all_five_restricted_blob_categories_aliased_in_allowed_fields() {
        let (guard, db, cold) = setup_store("capsule-five-restricted");
        let body = cold.put(b"SYNTH_MAIL_BODY_MARKER", None).unwrap().blob_id;
        let otp = cold.put(b"SYNTH_MAIL_OTP_MARKER", None).unwrap().blob_id;
        let ssh = cold.put(b"SYNTH_SSH_KEY_MARKER", None).unwrap().blob_id;
        let storage = cold
            .put(b"SYNTH_STORAGE_STATE_MARKER", None)
            .unwrap()
            .blob_id;
        let totp = cold.put(b"SYNTH_TOTP_SEED_MARKER", None).unwrap().blob_id;

        insert_test_entity(
            &db,
            "ent_mailbox",
            "email",
            "Mailbox",
            "{\"kind\":\"email\",\"address\":\"mailbox@example.com\"}",
        );
        db.conn()
            .execute(
                "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, verification_code_ref_json, body_text_ref_json, link_status, created_at) \
                 VALUES ('msg_five', 'ent_mailbox', 'uid-five', 'Code', 1, 'verification_code', ?1, ?2, 'linked', 1);",
                rusqlite::params![
                    json!({"cold_blob_id": otp}).to_string(),
                    json!({"cold_blob_id": body}).to_string(),
                ],
            )
            .unwrap();
        insert_test_entity(
            &db,
            "ent_alias_body",
            "email",
            "Alias Body",
            &json!({
                "kind": "email",
                "address": "alias-body@example.com",
                "password_ref": {"cold_blob_id": body}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_alias_otp",
            "email",
            "Alias OTP",
            &json!({
                "kind": "email",
                "address": "alias-otp@example.com",
                "username_ref": {"cold_blob_id": otp}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_ssh",
            "ssh_key",
            "SSH",
            &json!({
                "kind": "ssh_key",
                "algorithm": "ed25519",
                "public_key": "ssh-ed25519 AAAA",
                "fingerprint": "SHA256:five",
                "ssh_private_key_ref": {"cold_blob_id": ssh},
                "password_ref": {"cold_blob_id": ssh}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_storage",
            "platform_account",
            "Storage",
            &json!({
                "kind": "platform_account",
                "platform_name": "Storage",
                "storage_state_ref": {"cold_blob_id": storage},
                "username_ref": {"cold_blob_id": storage}
            })
            .to_string(),
        );
        insert_test_entity(
            &db,
            "ent_totp",
            "email",
            "TOTP",
            &json!({
                "kind": "email",
                "address": "totp@example.com",
                "totp_secret_ref": {"cold_blob_id": totp},
                "password_ref": {"cold_blob_id": totp}
            })
            .to_string(),
        );

        let out = guard.0.join("five-restricted.html");
        let outcome = export_offline_capsule(
            &db,
            &cold,
            &out,
            "capsule-five-pass",
            false,
            &["password_ref".to_string(), "username_ref".to_string()],
            &[],
            false,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(outcome.excluded.mail_messages, 1);
        assert_eq!(outcome.excluded.mail_otp_codes, 1);
        assert_eq!(outcome.excluded.ssh_private_keys, 1);
        assert_eq!(outcome.excluded.session_states, 1);
        assert_eq!(outcome.excluded.totp_seeds_omitted, 1);
        assert_eq!(
            outcome.excluded.other_restricted_blobs, 5,
            "5 个别名引用必须逐一计入 other_restricted_blobs"
        );

        let html = fs::read_to_string(&out).unwrap();
        let payload = capsule_payload_from_html(&html);
        let plain = open_capsule_payload(&payload, "capsule-five-pass").unwrap();
        let plain_text = String::from_utf8(plain).unwrap();
        for marker in [
            "SYNTH_MAIL_BODY_MARKER",
            "SYNTH_MAIL_OTP_MARKER",
            "SYNTH_SSH_KEY_MARKER",
            "SYNTH_STORAGE_STATE_MARKER",
            "SYNTH_TOTP_SEED_MARKER",
        ] {
            assert!(
                !plain_text.contains(marker),
                "受限块标记泄漏到胶囊载荷: {marker}"
            );
        }
        for blob_id in [&body, &otp, &ssh, &storage, &totp] {
            assert!(!plain_text.contains(blob_id), "胶囊不得包含冷块 ID");
        }
    }

    /// B-B6：明文 1 MiB 精确边界、300KB HTML 硬上限与 preview_only 语义。
    #[test]
    fn capsule_enforces_exact_one_mib_boundary_300kb_html_cap_and_preview_flag() {
        let (guard, db, cold) = setup_store("capsule-boundary");
        insert_test_entity(
            &db,
            "ent_boundary",
            "email",
            "Boundary",
            &json!({
                "kind": "email",
                "address": "boundary@example.com",
                "notes": ""
            })
            .to_string(),
        );
        let run = |notes: &str, preview_only: bool, name: &str| {
            db.conn()
                .execute(
                    "UPDATE entities SET attributes_json = ?1 WHERE id = 'ent_boundary';",
                    rusqlite::params![json!({
                        "kind": "email",
                        "address": "boundary@example.com",
                        "notes": notes
                    })
                    .to_string()],
                )
                .unwrap();
            export_offline_capsule(
                &db,
                &cold,
                &guard.0.join(name),
                "capsule-boundary-pass",
                false,
                &[],
                &[],
                preview_only,
                1_700_000_000_000,
            )
        };

        let target = CAPSULE_MAX_UNCOMPRESSED_BYTES as i64;
        let mut notes_len = 1_000_000usize;
        let mut actual_len = 0usize;
        for _ in 0..12 {
            let _ = run(&"A".repeat(notes_len), false, "probe.html");
            actual_len = last_capsule_plaintext_len();
            if actual_len as i64 == target {
                break;
            }
            let delta = target - actual_len as i64;
            notes_len = ((notes_len as i64) + delta).max(1) as usize;
        }
        assert_eq!(
            actual_len as i64, target,
            "必须精确命中 1_048_576 B 明文边界"
        );
        let exact = run(&"A".repeat(notes_len), false, "exact.html").unwrap();
        assert!(exact.size_bytes > 0);
        assert!(exact.under_300kb_budget);
        assert!(guard.0.join("exact.html").is_file());

        let over_notes = "A".repeat(notes_len + 1);
        let over = run(&over_notes, false, "over.html").unwrap_err();
        assert!(over.contains("1 MiB"), "unexpected error: {over}");
        assert!(!guard.0.join("over.html").exists());

        let incompressible = pseudo_random_text(400_000);
        let too_big_html = run(&incompressible, false, "incompressible.html").unwrap_err();
        assert!(
            too_big_html.contains("300000"),
            "unexpected error: {too_big_html}"
        );
        assert!(!guard.0.join("incompressible.html").exists());

        let preview_notes = "A".repeat(1024);
        let preview = run(&preview_notes, true, "preview.html").unwrap();
        assert_eq!(preview.size_bytes, 0);
        assert!(!preview.under_300kb_budget);
        assert!(!guard.0.join("preview.html").exists());
    }

    /// B-B9：`atomic_write` 写入/刷盘/替换任一失败都必须零 `.tmp` 残留且目标不变。
    #[test]
    fn atomic_write_leaves_no_tmp_files_and_preserves_target_on_all_errors() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-atomic-write-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("capsule.html");
        fs::write(&target, b"original-capsule-bytes").unwrap();
        for fault in [
            AtomicWriteFault::Write,
            AtomicWriteFault::Flush,
            AtomicWriteFault::Replace,
        ] {
            set_atomic_write_fault(Some(fault));
            let error = atomic_write(&target, b"replacement-bytes").unwrap_err();
            assert!(error.contains("故障注入"), "unexpected error: {error}");
            assert_eq!(
                fs::read(&target).unwrap(),
                b"original-capsule-bytes",
                "故障 {fault:?} 不得改动已有目标"
            );
            let tmp_files: Vec<String> = fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".tmp"))
                .collect();
            assert!(
                tmp_files.is_empty(),
                "故障 {fault:?} 残留临时文件: {tmp_files:?}"
            );
        }
        atomic_write(&target, b"replacement-bytes").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"replacement-bytes");
        let _ = fs::remove_dir_all(&dir);
    }
}
