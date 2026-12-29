//! 独立 Proton Pass 导入器（JSON / ZIP / CSV 三载体统一解析）。
//!
//! 安全边界：
//! * 全程只读内存解析，敏感字段不写日志、不落盘；
//! * ZIP 单文件解压硬上限 `<= 32 MiB`，拒绝路径穿越条目；
//! * `state == 2` 的回收站条目自动跳过并在 `warnings` 中诚实汇报。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

use serde_json::Value;
use zip::ZipArchive;

use crate::ipc::{
    ImportColumnMapping, ImportSampleRow, ImportSourceFormat, ImportTargetField, IpcError,
};

use super::parsers::{
    derive_platform_name, sample_rows_from_records, JSON_COLUMNS,
};
use super::{
    detect_card_brand, last4_of_card_number, normalize_header, only_digits, parse_expiry,
    suggested_target_for_column, target_field_is_sensitive, truncate_for_preview, validate_email,
    valid_totp_secret, CardInput, ImportRecord, ImportRecordKind, ParsedImport, ParsedRecord,
    SENSITIVE_MASK,
};

const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PROTON_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const PROTON_CSV_HEADERS: [&str; 8] = [
    "name", "url", "email", "username", "password", "note", "totp", "vault",
];

fn invalid(message: impl Into<String>) -> IpcError {
    IpcError::validation_failed(message)
}

fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

/// 判断字节流是否为 Proton Pass JSON 导出（顶层含 `vaults` 映射 + `items` 数组）。
pub fn looks_like_proton_json(bytes: &[u8]) -> bool {
    let text = match std::str::from_utf8(strip_bom(bytes)) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let root: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let Some(object) = root.as_object() else {
        return false;
    };
    let Some(vaults) = object.get("vaults").and_then(Value::as_object) else {
        return false;
    };
    if object.get("items").and_then(Value::as_array).is_some() {
        return true;
    }
    vaults
        .values()
        .any(|vault| vault.get("items").and_then(Value::as_array).is_some())
}

/// 判断 CSV 表头是否匹配 Proton Pass 导出列集合。
pub fn is_proton_csv_header(header_line: &str) -> bool {
    let headers: BTreeSet<String> = header_line
        .trim_start_matches('\u{feff}')
        .split(',')
        .map(normalize_header)
        .filter(|value| !value.is_empty())
        .collect();
    PROTON_CSV_HEADERS
        .iter()
        .all(|required| headers.contains(*required))
}

fn is_safe_zip_entry_name(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.contains(':')
        || normalized.split('/').any(|part| part == "..")
    {
        return false;
    }
    true
}

fn zip_data_json_index(archive: &mut ZipArchive<impl Read + std::io::Seek>) -> Option<usize> {
    let mut fallback = None;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name().replace('\\', "/");
        if !is_safe_zip_entry_name(&name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "proton pass/data.json" {
            return Some(index);
        }
        if lower == "data.json" || lower.ends_with("/data.json") {
            fallback = Some(index);
        }
    }
    fallback
}

/// 判断 ZIP 文件是否包含 Proton Pass 的 `data.json`。
pub fn zip_contains_proton_export(path: &Path) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return false;
    };
    zip_data_json_index(&mut archive).is_some()
}

/// 解析 Proton Pass 文件（JSON / ZIP / CSV 自动识别）。
pub fn parse_file(path: &Path) -> Result<ParsedImport, IpcError> {
    let bytes = fs::read(path).map_err(|err| IpcError::storage(format!("读取导入文件失败: {err}")))?;
    if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(IpcError::invalid_argument("导入文件超过大小上限"));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return parse_zip(&bytes);
    }
    let text = std::str::from_utf8(strip_bom(&bytes))
        .map_err(|_| invalid("Proton Pass 导入文件必须是 UTF-8 编码"))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return parse_proton_json(&bytes);
    }
    let header = trimmed.lines().next().unwrap_or("");
    if is_proton_csv_header(header) {
        return parse_proton_csv(text);
    }
    Err(invalid(
        "无法识别 Proton Pass 导出格式（需 JSON / 含 data.json 的 ZIP / 标准 CSV）",
    ))
}

fn parse_zip(bytes: &[u8]) -> Result<ParsedImport, IpcError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| invalid(format!("Proton Pass ZIP 无法打开: {err}")))?;
    let index = zip_data_json_index(&mut archive)
        .ok_or_else(|| invalid("Proton Pass ZIP 中未找到 data.json"))?;
    let mut entry = archive
        .by_index(index)
        .map_err(|_| invalid("Proton Pass ZIP 条目无法读取"))?;
    if entry.size() > MAX_PROTON_ZIP_ENTRY_BYTES {
        return Err(invalid("Proton Pass ZIP 内 data.json 超过 32 MiB 上限"));
    }
    let mut data = Vec::new();
    {
        let mut limited = (&mut entry).take(MAX_PROTON_ZIP_ENTRY_BYTES + 1);
        limited
            .read_to_end(&mut data)
            .map_err(|_| invalid("读取 Proton Pass ZIP 条目失败"))?;
    }
    if data.len() as u64 > MAX_PROTON_ZIP_ENTRY_BYTES {
        return Err(invalid("Proton Pass ZIP 内 data.json 超过 32 MiB 上限"));
    }
    parse_proton_json(&data)
}

fn json_str<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn json_string(value: &Value, keys: &[&str]) -> Option<String> {
    json_str(value, keys).map(str::to_string)
}

fn percent_decode(input: &str) -> String {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (nibble(bytes[index + 1]), nibble(bytes[index + 2])) {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn normalize_totp_secret(raw: &str) -> Option<String> {
    let normalized: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    valid_totp_secret(&normalized).then_some(normalized)
}

fn extract_totp_secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let query = trimmed.split_once('?')?.1;
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                if key.eq_ignore_ascii_case("secret") {
                    let decoded = percent_decode(value);
                    if let Some(secret) = normalize_totp_secret(&decoded) {
                        return Some(secret);
                    }
                }
            }
        }
        return None;
    }
    normalize_totp_secret(trimmed)
}

fn first_url(content: &Value) -> Option<String> {
    if let Some(urls) = content.get("urls").and_then(Value::as_array) {
        for entry in urls {
            let candidate = entry
                .as_str()
                .or_else(|| entry.get("url").and_then(Value::as_str))
                .map(str::trim)
                .filter(|text| !text.is_empty());
            if let Some(value) = candidate {
                return Some(value.to_string());
            }
        }
    }
    json_string(content, &["url"])
}

fn card_expiry(content: &Value) -> (Option<u8>, Option<u16>) {
    if let Some(text) = json_str(content, &["expirationDate", "expiry", "expiration"]) {
        if let Some((month, year)) = parse_expiry(text) {
            return (Some(month), Some(year));
        }
    }
    let month = content
        .get("expirationMonth")
        .or_else(|| content.get("expMonth"))
        .and_then(Value::as_u64)
        .and_then(|value| u8::try_from(value).ok())
        .filter(|value| (1..=12).contains(value));
    let year = content
        .get("expirationYear")
        .or_else(|| content.get("expYear"))
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .map(|value| if value < 100 { 2000 + value } else { value });
    (month, year)
}

fn proton_item_type(item: &Value, content: &Value) -> String {
    let raw = json_str(content, &["type"])
        .or_else(|| json_str(item, &["type", "itemType"]))
        .unwrap_or("")
        .to_ascii_lowercase();
    if !raw.is_empty() {
        return raw;
    }
    if json_str(content, &["cardNumber", "number"]).is_some()
        || json_str(content, &["cvv"]).is_some()
    {
        return "creditcard".to_string();
    }
    if json_str(content, &["itemEmail", "itemUsername", "password"]).is_some()
        || content.get("urls").is_some()
        || json_str(content, &["totpUri"]).is_some()
    {
        return "login".to_string();
    }
    "note".to_string()
}

fn build_login_record(
    item: &Value,
    content: &Value,
    group_name: Option<String>,
) -> ImportRecord {
    let name = json_string(content, &["name", "title"])
        .or_else(|| json_string(item, &["name"]));
    let raw_email = json_string(content, &["itemEmail", "email"]);
    let raw_username = json_string(content, &["itemUsername", "username"]);
    let password = json_str(content, &["password"])
        .map(str::to_string)
        .filter(|value| !value.is_empty());
    let url = first_url(content);
    let totp_raw = json_string(content, &["totpUri", "totp", "otp"]);
    let totp_secret = totp_raw.as_deref().and_then(extract_totp_secret);
    let note = json_string(content, &["note", "notes"]);

    let (email, username) = match (raw_email, raw_username) {
        (Some(email), Some(username)) => {
            let email_ok = validate_email(&email);
            (
                email_ok.then_some(email.clone()),
                if username.is_empty() { None } else { Some(username) },
            )
        }
        (Some(email), None) => {
            if validate_email(&email) {
                (Some(email), None)
            } else {
                (None, Some(email))
            }
        }
        (None, Some(username)) => (None, Some(username)),
        (None, None) => (None, None),
    };

    let display_name = name
        .or_else(|| username.clone())
        .or_else(|| email.clone())
        .or_else(|| url.clone())
        .unwrap_or_else(|| "Proton Pass 条目".to_string());
    let platform_name = url.as_deref().and_then(derive_platform_name);
    let mut record = ImportRecord::new(ImportRecordKind::Account, display_name);
    record.platform_name = platform_name;
    record.login_url = url;
    record.username = username;
    record.email = email;
    record.password = password;
    record.totp_secret = totp_secret;
    record.notes = note;
    record.group_name = group_name;
    record
}

fn build_card_record(
    item: &Value,
    content: &Value,
    group_name: Option<String>,
) -> ImportRecord {
    let name = json_string(content, &["name", "title"])
        .or_else(|| json_string(item, &["name"]));
    let number = json_string(content, &["cardNumber", "number"]);
    let digits = number.as_deref().map(only_digits).unwrap_or_default();
    let last4 = number
        .as_deref()
        .and_then(last4_of_card_number)
        .or_else(|| (digits.len() >= 4).then(|| digits[digits.len() - 4..].to_string()));
    let holder = json_string(content, &["cardholderName", "cardholder", "holderName"]);
    let cvv = json_string(content, &["cvv", "cvc"]);
    let pin = json_string(content, &["pin"]);
    let (expiry_month, expiry_year) = card_expiry(content);
    let brand = number
        .as_deref()
        .map(detect_card_brand)
        .unwrap_or("other")
        .to_string();
    let display_name = name
        .clone()
        .or_else(|| last4.as_ref().map(|tail| format!("银行卡 •••• {tail}")))
        .unwrap_or_else(|| "Proton Pass 银行卡".to_string());
    let mut notes_parts: Vec<String> = Vec::new();
    if let Some(note) = json_string(content, &["note", "notes"]) {
        notes_parts.push(note);
    }
    if let Some(pin) = pin {
        notes_parts.push(format!("PIN: {pin}"));
    }
    let notes = if notes_parts.is_empty() {
        None
    } else {
        Some(notes_parts.join("\n"))
    };
    let card = CardInput {
        label: name,
        brand: Some(brand),
        number,
        last4,
        cvv,
        expiry_month,
        expiry_year,
        holder_name: holder,
        address: None,
    };
    let mut record = ImportRecord::new(ImportRecordKind::Card, display_name);
    record.card = Some(card);
    record.notes = notes;
    record.group_name = group_name;
    record
}

fn build_note_or_alias_record(
    item: &Value,
    content: &Value,
    group_name: Option<String>,
    is_alias: bool,
) -> ImportRecord {
    let name = json_string(content, &["name", "title"])
        .or_else(|| json_string(item, &["name"]));
    let alias_email = json_string(item, &["aliasEmail"])
        .or_else(|| json_string(content, &["aliasEmail", "email"]));
    let note = json_string(content, &["note", "notes"]);
    let display_name = name
        .or_else(|| alias_email.clone())
        .unwrap_or_else(|| {
            if is_alias {
                "Proton Pass 别名".to_string()
            } else {
                "Proton Pass 笔记".to_string()
            }
        });
    let mut record = ImportRecord::new(ImportRecordKind::Account, display_name);
    if let Some(alias) = alias_email {
        if validate_email(&alias) {
            record.email = Some(alias);
        } else {
            record.username = Some(alias);
        }
    }
    record.notes = note;
    record.group_name = group_name;
    record
}

fn parse_proton_json(data: &[u8]) -> Result<ParsedImport, IpcError> {
    let text = std::str::from_utf8(strip_bom(data))
        .map_err(|_| invalid("Proton Pass JSON 必须是 UTF-8 编码"))?;
    let root: Value = serde_json::from_str(text)
        .map_err(|err| invalid(format!("Proton Pass JSON 无法解析: {err}")))?;
    let object = root
        .as_object()
        .ok_or_else(|| invalid("Proton Pass JSON 顶层必须是对象"))?;
    let mut vault_names: BTreeMap<String, String> = BTreeMap::new();
    let mut items: Vec<(Value, Option<String>)> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let has_vaults = object.get("vaults").and_then(Value::as_object).is_some();
    let has_items = object.get("items").and_then(Value::as_array).is_some();
    if !has_vaults && !has_items {
        return Err(invalid("Proton Pass JSON 缺少 vaults 或 items 字段"));
    }
    if let Some(vaults) = object.get("vaults").and_then(Value::as_object) {
        for (vault_id, vault) in vaults {
            let vault_name = vault
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| vault_id.clone());
            vault_names.insert(vault_id.clone(), vault_name);
            if let Some(vault_items) = vault.get("items").and_then(Value::as_array) {
                for item in vault_items {
                    let id = item.get("itemId").and_then(Value::as_str).unwrap_or("");
                    if !id.is_empty() && !seen_ids.insert(id.to_string()) {
                        continue;
                    }
                    items.push((item.clone(), Some(vault_id.clone())));
                }
            }
        }
    }
    if let Some(top_items) = object.get("items").and_then(Value::as_array) {
        for item in top_items {
            let id = item.get("itemId").and_then(Value::as_str).unwrap_or("");
            if !id.is_empty() && !seen_ids.insert(id.to_string()) {
                continue;
            }
            let vault_id = item
                .get("vaultId")
                .and_then(Value::as_str)
                .map(str::to_string);
            items.push((item.clone(), vault_id));
        }
    }
    if items.is_empty() {
        return Err(invalid("Proton Pass JSON 未包含任何条目"));
    }

    let mut records: Vec<ParsedRecord> = Vec::new();
    let mut skipped_trash = 0u64;
    let mut total_rows = 0u64;
    for (index, (item, vault_id)) in items.iter().enumerate() {
        total_rows += 1;
        let state = item.get("state").and_then(Value::as_i64).unwrap_or(1);
        if state == 2 {
            skipped_trash += 1;
            continue;
        }
        let content = item
            .get("content")
            .or_else(|| item.get("data"))
            .unwrap_or(item);
        let group_name = vault_id
            .as_ref()
            .and_then(|id| vault_names.get(id))
            .cloned()
            .or_else(|| {
                item.get("vaultId")
                    .and_then(Value::as_str)
                    .and_then(|id| vault_names.get(id))
                    .cloned()
            });
        let item_type = proton_item_type(item, content);
        let record = match item_type.as_str() {
            "creditcard" | "credit_card" | "card" => {
                build_card_record(item, content, group_name)
            }
            "note" | "notes" | "securenote" | "secure_note" => {
                build_note_or_alias_record(item, content, group_name, false)
            }
            "alias" => build_note_or_alias_record(item, content, group_name, true),
            _ => build_login_record(item, content, group_name),
        };
        records.push(ParsedRecord {
            row_number: index as u64 + 1,
            record,
        });
    }
    let mut warnings = Vec::new();
    if skipped_trash > 0 {
        warnings.push(format!(
            "已跳过 {skipped_trash} 条 Proton Pass 回收站条目（state=2）"
        ));
    }
    let sample_records: Vec<ImportRecord> = records
        .iter()
        .take(5)
        .map(|parsed| parsed.record.clone())
        .collect();
    Ok(ParsedImport {
        format: ImportSourceFormat::ProtonPassJson,
        total_rows,
        columns: JSON_COLUMNS.iter().map(|value| value.to_string()).collect(),
        suggested_mappings: super::parsers::json_suggested_mappings(),
        sample_rows: sample_rows_from_records(&sample_records),
        records,
        failures: Vec::new(),
        warnings,
    })
}

fn parse_proton_csv(text: &str) -> Result<ParsedImport, IpcError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::Headers)
        .from_reader(text.as_bytes());
    let raw_headers = reader
        .headers()
        .map_err(|err| invalid(format!("Proton Pass CSV 表头解析失败: {err}")))?
        .clone();
    let headers: Vec<String> = raw_headers
        .iter()
        .map(|value| value.trim_start_matches('\u{feff}').trim().to_string())
        .collect();
    let normalized: Vec<String> = headers.iter().map(|value| normalize_header(value)).collect();
    let column_index = |name: &str| normalized.iter().position(|item| item == name);

    let mut records: Vec<ParsedRecord> = Vec::new();
    let mut failures = Vec::new();
    let mut row_counter = 0u64;
    for (row_index, row) in reader.records().enumerate() {
        let row = row.map_err(|err| invalid(format!("Proton Pass CSV 行解析失败: {err}")))?;
        row_counter += 1;
        let row_number = row_index as u64 + 1;
        let get = |name: &str| -> Option<String> {
            column_index(name)
                .and_then(|index| row.get(index))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        let name = get("name");
        let url = get("url");
        let email_raw = get("email");
        let username_raw = get("username");
        let password = get("password");
        let note = get("note");
        let totp_raw = get("totp");
        let vault = get("vault");
        if name.is_none()
            && url.is_none()
            && email_raw.is_none()
            && username_raw.is_none()
            && password.is_none()
            && note.is_none()
            && totp_raw.is_none()
        {
            continue;
        }
        let totp_secret = totp_raw.as_deref().and_then(extract_totp_secret);
        let (email, username) = match (email_raw, username_raw) {
            (Some(email), Some(username)) => (
                validate_email(&email).then_some(email),
                Some(username),
            ),
            (Some(email), None) => {
                if validate_email(&email) {
                    (Some(email), None)
                } else {
                    (None, Some(email))
                }
            }
            (None, Some(username)) => (None, Some(username)),
            (None, None) => (None, None),
        };
        let display_name = name
            .or_else(|| username.clone())
            .or_else(|| email.clone())
            .or_else(|| url.clone())
            .unwrap_or_else(|| format!("Proton Pass 条目 {row_number}"));
        let platform_name = url.as_deref().and_then(derive_platform_name);
        let mut record = ImportRecord::new(ImportRecordKind::Account, display_name);
        record.platform_name = platform_name;
        record.login_url = url;
        record.username = username;
        record.email = email;
        record.password = password;
        record.totp_secret = totp_secret;
        record.notes = note;
        record.group_name = vault;
        records.push(ParsedRecord {
            row_number,
            record,
        });
    }
    let _ = &mut failures;

    let suggested_mappings: Vec<ImportColumnMapping> = headers
        .iter()
        .filter_map(|header| {
            let target = suggested_target_for_column(header);
            (target != ImportTargetField::Ignore).then(|| ImportColumnMapping {
                source_column: header.clone(),
                target_field: target,
            })
        })
        .collect();
    let mut sample_rows = Vec::new();
    for (index, parsed) in records.iter().take(5).enumerate() {
        let record = &parsed.record;
        let mut cells = BTreeMap::new();
        for header in &headers {
            let target = suggested_target_for_column(header);
            let raw = match target {
                ImportTargetField::DisplayName => record.display_name.clone(),
                ImportTargetField::LoginUrl => record.login_url.clone().unwrap_or_default(),
                ImportTargetField::Username => record.username.clone().unwrap_or_default(),
                ImportTargetField::Email => record.email.clone().unwrap_or_default(),
                ImportTargetField::Password => record.password.clone().unwrap_or_default(),
                ImportTargetField::TotpSecret => record.totp_secret.clone().unwrap_or_default(),
                ImportTargetField::Notes => record.notes.clone().unwrap_or_default(),
                ImportTargetField::GroupName => record.group_name.clone().unwrap_or_default(),
                _ => String::new(),
            };
            let cell = if target_field_is_sensitive(target) && !raw.is_empty() {
                SENSITIVE_MASK.to_string()
            } else {
                truncate_for_preview(&raw, 96)
            };
            cells.insert(header.clone(), cell);
        }
        sample_rows.push(ImportSampleRow {
            row_number: index as u64 + 1,
            cells,
        });
    }
    Ok(ParsedImport {
        format: ImportSourceFormat::ProtonPassJson,
        total_rows: row_counter,
        columns: headers,
        suggested_mappings,
        sample_rows,
        records,
        failures,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::import::test_support::ImportHarness;
    use std::io::Write;

    fn sample_json() -> String {
        r#"{
          "version": "1.0.0",
          "vaults": {
            "vault-personal": { "name": "Personal", "items": [] },
            "vault-work": { "name": "Work", "items": [] }
          },
          "items": [
            {
              "itemId": "item-login",
              "vaultId": "vault-personal",
              "state": 1,
              "content": {
                "type": "login",
                "name": "Example Login",
                "itemEmail": "alice@example.com",
                "itemUsername": "alice",
                "password": "S3cret!Proton",
                "urls": [{ "url": "https://login.example.com/app" }],
                "totpUri": "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                "note": "login note"
              }
            },
            {
              "itemId": "item-card",
              "vaultId": "vault-work",
              "state": 1,
              "content": {
                "type": "creditCard",
                "name": "Corporate Card",
                "cardNumber": "4242 4242 4242 4242",
                "cardholderName": "Alice Doe",
                "expirationDate": "12/2029",
                "cvv": "123",
                "pin": "4321",
                "note": "card note"
              }
            },
            {
              "itemId": "item-note",
              "vaultId": "vault-personal",
              "state": 1,
              "content": { "type": "note", "name": "Recovery Codes", "note": "keep offline" }
            },
            {
              "itemId": "item-alias",
              "vaultId": "vault-personal",
              "state": 1,
              "aliasEmail": "alias@pass.example",
              "content": { "type": "alias", "name": "Shopping Alias", "note": "alias note" }
            },
            {
              "itemId": "item-trash",
              "vaultId": "vault-personal",
              "state": 2,
              "content": { "type": "login", "name": "Deleted Login", "password": "old" }
            }
          ]
        }"#
        .to_string()
    }

    #[test]
    fn proton_json_maps_login_card_note_alias_and_skips_trash() {
        let harness = ImportHarness::new("proton-json");
        let path = harness.write_input("proton-pass.json", sample_json().as_bytes());
        let parsed = parse_file(&path).unwrap();
        assert_eq!(parsed.format, ImportSourceFormat::ProtonPassJson);
        assert_eq!(parsed.total_rows, 5);
        assert_eq!(parsed.records.len(), 4);
        assert!(parsed.warnings.iter().any(|w| w.contains("state=2")));

        let login = &parsed.records[0].record;
        assert_eq!(login.kind, ImportRecordKind::Account);
        assert_eq!(login.display_name, "Example Login");
        assert_eq!(login.username.as_deref(), Some("alice"));
        assert_eq!(login.email.as_deref(), Some("alice@example.com"));
        assert_eq!(login.password.as_deref(), Some("S3cret!Proton"));
        assert_eq!(login.login_url.as_deref(), Some("https://login.example.com/app"));
        assert_eq!(login.platform_name.as_deref(), Some("login.example.com"));
        assert_eq!(login.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(login.group_name.as_deref(), Some("Personal"));
        assert_eq!(login.notes.as_deref(), Some("login note"));

        let card = &parsed.records[1].record;
        assert_eq!(card.kind, ImportRecordKind::Card);
        let card_input = card.card.as_ref().unwrap();
        assert_eq!(card_input.last4.as_deref(), Some("4242"));
        assert_eq!(card_input.cvv.as_deref(), Some("123"));
        assert_eq!(card_input.expiry_month, Some(12));
        assert_eq!(card_input.expiry_year, Some(2029));
        assert_eq!(card_input.holder_name.as_deref(), Some("Alice Doe"));
        assert!(card.notes.as_deref().unwrap_or("").contains("PIN: 4321"));
        assert_eq!(card.group_name.as_deref(), Some("Work"));

        let note = &parsed.records[2].record;
        assert_eq!(note.display_name, "Recovery Codes");
        assert_eq!(note.notes.as_deref(), Some("keep offline"));

        let alias = &parsed.records[3].record;
        assert_eq!(alias.display_name, "Shopping Alias");
        assert_eq!(alias.email.as_deref(), Some("alias@pass.example"));

        for row in &parsed.sample_rows {
            assert!(!row.cells.values().any(|value| value.contains("S3cret!Proton")));
        }
    }

    #[test]
    fn proton_zip_reads_nested_data_json() {
        let harness = ImportHarness::new("proton-zip");
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer
                .start_file("Proton Pass/data.json", options)
                .unwrap();
            writer.write_all(sample_json().as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = buffer.into_inner();
        let path = harness.write_input("proton-pass.zip", &zip_bytes);
        assert!(zip_contains_proton_export(&path));
        let parsed = parse_file(&path).unwrap();
        assert_eq!(parsed.records.len(), 4);
        assert_eq!(parsed.records[0].record.password.as_deref(), Some("S3cret!Proton"));
    }

    #[test]
    fn proton_zip_rejects_path_traversal_and_missing_data_json() {
        let harness = ImportHarness::new("proton-zip-bad");
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer.start_file("../evil.json", options).unwrap();
            writer.write_all(b"{}").unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = buffer.into_inner();
        let path = harness.write_input("evil.zip", &zip_bytes);
        assert!(!zip_contains_proton_export(&path));
        let err = parse_file(&path).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
    }

    #[test]
    fn proton_csv_maps_standard_headers() {
        let harness = ImportHarness::new("proton-csv");
        let csv_text = "name,url,email,username,password,note,totp,vault\nCSV Login,https://csv.example.com/login,csv@example.com,csvuser,Csv#Pass1,csv note,otpauth://totp/CSV?secret=JBSWY3DPEHPK3PXP,Personal\n";
        let path = harness.write_input("proton-pass.csv", csv_text.as_bytes());
        let parsed = parse_file(&path).unwrap();
        assert_eq!(parsed.format, ImportSourceFormat::ProtonPassJson);
        assert_eq!(parsed.records.len(), 1);
        let record = &parsed.records[0].record;
        assert_eq!(record.display_name, "CSV Login");
        assert_eq!(record.email.as_deref(), Some("csv@example.com"));
        assert_eq!(record.username.as_deref(), Some("csvuser"));
        assert_eq!(record.password.as_deref(), Some("Csv#Pass1"));
        assert_eq!(record.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(record.group_name.as_deref(), Some("Personal"));
        let password_cell = parsed.sample_rows[0].cells.get("password").cloned().unwrap_or_default();
        assert_eq!(password_cell, SENSITIVE_MASK);
    }

    #[test]
    fn proton_detect_format_routes_json_zip_csv() {
        let harness = ImportHarness::new("proton-detect");
        let json_path = harness.write_input("proton.json", sample_json().as_bytes());
        assert_eq!(
            crate::core::import::parsers::detect_format(&json_path, None).unwrap(),
            ImportSourceFormat::ProtonPassJson
        );
        let csv_path = harness.write_input(
            "proton.csv",
            b"name,url,email,username,password,note,totp,vault\nA,https://a.example,a@example.com,a,P#ss1,,,\n",
        );
        assert_eq!(
            crate::core::import::parsers::detect_format(&csv_path, None).unwrap(),
            ImportSourceFormat::ProtonPassJson
        );
        let bitwarden_path = harness.write_input("bw.json", b"{\"items\":[],\"folders\":[]}");
        assert_eq!(
            crate::core::import::parsers::detect_format(&bitwarden_path, None).unwrap(),
            ImportSourceFormat::BitwardenJson
        );
    }

    #[test]
    fn proton_format_detection_helpers() {
        assert!(looks_like_proton_json(sample_json().as_bytes()));
        assert!(!looks_like_proton_json(b"{\"items\":[],\"folders\":[]}"));
        assert!(is_proton_csv_header(
            "name,url,email,username,password,note,totp,vault"
        ));
        assert!(!is_proton_csv_header("name,url,username,password"));
    }
}
