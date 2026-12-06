//! 防锁定便携导出与 `<300KB` 离线 HTML 胶囊导出器。
//!
//! 胶囊为冻结线缆协议：明文 JSON -> raw deflate -> Scrypt(32768/8/1) ->
//! XChaCha20-Poly1305(nonce, AAD = `anchor-vault-offline-capsule:v1`) ->
//! 单文件 HTML。加密口令只用于胶囊，落盘前不保留任何明文。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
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
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{CapsuleExcludedSensitiveCounts, PortableArchiveFormat};

pub const CAPSULE_AAD: &[u8] = b"anchor-vault-offline-capsule:v1";
pub const CAPSULE_SCRYPT_N: u32 = 32_768;
pub const CAPSULE_SCRYPT_R: u8 = 8;
pub const CAPSULE_SCRYPT_P: u8 = 1;
pub const CAPSULE_BUDGET_BYTES: usize = 300_000;

static EXPORT_SEQ: AtomicU64 = AtomicU64::new(1);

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
    {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| format!("创建临时导出文件失败: {err}"))?;
        file.write_all(bytes)
            .map_err(|err| format!("写入临时导出文件失败: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("刷盘临时导出文件失败: {err}"))?;
    }
    let previous = path.with_file_name(format!(".{file_name}.prev"));
    let _ = fs::remove_file(&previous);
    let had_previous = path.exists();
    if had_previous {
        fs::rename(path, &previous)
            .map_err(|err| format!("暂存旧导出文件失败: {err}"))?;
    }
    match fs::rename(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&previous);
            Ok(())
        }
        Err(err) => {
            if had_previous {
                let _ = fs::rename(&previous, path);
            }
            let _ = fs::remove_file(&tmp);
            Err(format!("原子替换导出文件失败: {err}"))
        }
    }
}

fn neutralize_csv_cell(cell: &str) -> String {
    match cell.chars().next() {
        Some(first) if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') => {
            format!("'{cell}")
        }
        _ => cell.to_string(),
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
    row: &EntityRow,
    include_totp: bool,
    allowed_keys: Option<&HashSet<String>>,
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
            match key.as_str() {
                "private_key_ref" => {
                    counts.ssh_private_keys += blob_refs;
                    continue;
                }
                "session_state_ref" => {
                    counts.session_states += blob_refs;
                    continue;
                }
                _ if !is_capsule_secret_ref_exportable(key) => {
                    counts.other_restricted_blobs += blob_refs;
                    continue;
                }
                _ => {}
            }

            let allowed = allowed_keys
                .map(|set| {
                    set.contains(key.as_str())
                        || set.contains(key.strip_suffix("_ref").unwrap_or(key))
                })
                .unwrap_or(true);
            if !allowed {
                counts.other_restricted_blobs += blob_refs;
                continue;
            }
            if let Some(blob_id) = extract_blob_id(value) {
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

fn entity_json(row: &EntityRow, include_secrets: bool, secret_count: &mut u64) -> Value {
    let mut attributes = row.attributes.clone();
    if !include_secrets {
        strip_secret_refs(&mut attributes, secret_count);
    } else {
        *secret_count += count_blob_refs(&attributes) as u64;
    }
    json!({
        "id": row.id,
        "entity_type": row.entity_type,
        "display_name": row.display_name,
        "region_code": row.region_code,
        "status": row.status,
        "tags": row.tags,
        "archived_at": row.archived_at,
        "attributes": attributes,
    })
}

fn strip_secret_refs(value: &mut Value, secret_count: &mut u64) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if key.ends_with("_ref") || key.ends_with("_refs") || key.ends_with("_blob") {
                    if let Some(removed) = map.remove(&key) {
                        *secret_count += count_blob_refs(&removed).max(1) as u64;
                    }
                } else if let Some(child) = map.get_mut(&key) {
                    strip_secret_refs(child, secret_count);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_secret_refs(item, secret_count);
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
    output_path: &Path,
    format: PortableArchiveFormat,
    include_secrets: bool,
    include_archived: bool,
    group_ids: &[String],
    now_ms: i64,
) -> Result<PortableExportOutcome, String> {
    let rows = load_entities(db, group_ids, include_archived)?;
    let entity_ids: HashSet<String> = rows.iter().map(|row| row.id.clone()).collect();
    let edges = load_edges(db, &entity_ids)?;

    let mut secret_count = 0u64;
    let entities: Vec<Value> = rows
        .iter()
        .map(|row| entity_json(row, include_secrets, &mut secret_count))
        .collect();

    let bundle = json!({
        "format": "anchor-vault-portable-json",
        "v": 1,
        "exported_at_ms": now_ms,
        "entities": entities,
        "edges": edges,
    });
    let bundle_bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|err| format!("序列化便携 JSON 失败: {err}"))?;
    let csv_bytes = build_csv(&entities)?;

    let bytes = match format {
        PortableArchiveFormat::JsonBundle => bundle_bytes,
        PortableArchiveFormat::CsvTable => csv_bytes,
        PortableArchiveFormat::ZipArchive => {
            let mut buffer = Vec::new();
            {
                let cursor = std::io::Cursor::new(&mut buffer);
                let mut zip = ZipWriter::new(cursor);
                let options = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zip.start_file("entities.json", options)
                    .map_err(|err| format!("创建 ZIP 实体 JSON 失败: {err}"))?;
                zip.write_all(&bundle_bytes)
                    .map_err(|err| format!("写入 ZIP 实体 JSON 失败: {err}"))?;
                zip.start_file("entities.csv", options)
                    .map_err(|err| format!("创建 ZIP 实体 CSV 失败: {err}"))?;
                zip.write_all(&csv_bytes)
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
    };

    atomic_write(output_path, &bytes)?;
    Ok(PortableExportOutcome {
        output_path: output_path.to_string_lossy().into_owned(),
        entity_count: rows.len() as u64,
        edge_count: edges.len() as u64,
        secret_fields_exported: secret_count,
        size_bytes: bytes.len() as u64,
        sha256: crypto::hex_encode(&Sha256::digest(&bytes)),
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
            row,
            include_totp_seeds,
            allowed_keys.as_ref(),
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
            under_300kb_budget: true,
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
