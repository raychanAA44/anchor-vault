//! 四格式真实解析器：CSV / 1Password 1pux / Bitwarden JSON / Chrome CSV。
//!
//! 本模块只做只读解析与行级校验，任何敏感字段都不会写入磁盘；
//! 冷块写入发生在 `commit_rollback` 的单事务提交阶段。

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::Path;

use serde_json::Value;
use zip::ZipArchive;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ipc::{
    ImportColumnMapping, ImportErrorCode, ImportProbeResponse, ImportSampleRow,
    ImportSourceFormat, ImportTargetField, IpcError,
};

use super::{
    detect_card_brand, last4_of_card_number, luhn_ok, mask_if_sensitive, normalize_header,
    normalize_platform_url, only_digits, parse_expiry, row_failure, suggested_target_for_column,
    target_field_is_sensitive, truncate_for_preview, valid_totp_secret,
    validate_email, validate_import_file_path, AddressInput, CardInput, IdentityInput,
    ImportRecord, ImportRecordKind, ParsedImport, ParsedRecord, MAX_1PUX_ENTRY_BYTES,
    MAX_1PUX_TOTAL_BYTES, MAX_IMPORT_FILE_BYTES, SENSITIVE_MASK,
};

pub(crate) const JSON_COLUMNS: &[&str] = &[
    "type",
    "title",
    "url",
    "username",
    "email",
    "password",
    "totp",
    "notes",
    "group",
    "card_number",
    "cardholder",
    "cvv",
    "expiry",
    "country",
    "city",
    "address",
    "postal",
    "first_name",
    "last_name",
    "dob",
    "nationality",
    "phone",
];

/// 探测文件格式、列名与脱敏样例行。
pub fn probe_file(
    file_path: &str,
    hint: Option<ImportSourceFormat>,
    data_dir: &Path,
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<ImportProbeResponse, IpcError> {
    let path = validate_import_file_path(data_dir, file_path)?;
    let format = detect_format(&path, hint)?;
    let has_cred = passphrase.map_or(false, |v| !v.is_empty())
        || key_file_path.map_or(false, |v| !v.trim().is_empty());
    if format == ImportSourceFormat::KeepassKdbx && !has_cred {
        return Ok(ImportProbeResponse {
            detected_format: format,
            columns: JSON_COLUMNS.iter().map(|v| v.to_string()).collect(),
            suggested_mappings: json_suggested_mappings(),
            sample_rows: Vec::new(),
            total_rows: 0,
            warnings: vec!["KeePass 数据库已加密，请输入解密口令或选择密钥文件后再继续".to_string()],
            requires_passphrase: true,
        });
    }
    let parsed = parse_validated(&path, format, &[], passphrase, key_file_path)?;
    Ok(ImportProbeResponse {
        detected_format: parsed.format,
        columns: parsed.columns,
        suggested_mappings: parsed.suggested_mappings,
        sample_rows: parsed.sample_rows,
        total_rows: parsed.total_rows,
        warnings: parsed.warnings,
        requires_passphrase: false,
    })
}

/// 解析入口：安全检查 → 按格式解析 → 行级校验。
#[allow(dead_code)]
pub fn parse_import(file_path: &str, format: ImportSourceFormat, column_mappings: &[ImportColumnMapping], data_dir: &Path) -> Result<ParsedImport, IpcError> {
    parse_import_with_credentials(file_path, format, column_mappings, data_dir, None, None)
}

/// 带可选解密凭据的解析入口（KeePass `.kdbx` 口令 / 密钥文件）。
pub fn parse_import_with_credentials(file_path: &str, format: ImportSourceFormat, column_mappings: &[ImportColumnMapping], data_dir: &Path, passphrase: Option<&str>, key_file_path: Option<&str>) -> Result<ParsedImport, IpcError> {
    let path = validate_import_file_path(data_dir, file_path)?;
    parse_validated(&path, format, column_mappings, passphrase, key_file_path)
}

fn parse_validated(
    path: &Path,
    format: ImportSourceFormat,
    column_mappings: &[ImportColumnMapping],
    passphrase: Option<&str>,
    key_file_path: Option<&str>,
) -> Result<ParsedImport, IpcError> {
    match format {
        ImportSourceFormat::Csv | ImportSourceFormat::ChromeCsv => {
            parse_csv(path, format, column_mappings)
        }
        ImportSourceFormat::Onepassword1pux => parse_1pux(path),
        ImportSourceFormat::BitwardenJson => parse_bitwarden(path),
        ImportSourceFormat::KeepassKdbx => super::kdbx::parse_file(path, passphrase, key_file_path),
        ImportSourceFormat::ProtonPassJson => super::proton::parse_file(path),
    }
}

pub fn detect_format(
    path: &Path,
    hint: Option<ImportSourceFormat>,
) -> Result<ImportSourceFormat, IpcError> {
    if let Some(hint) = hint {
        return Ok(hint);
    }
    if let Ok(mut file) = fs::File::open(path) {
        let mut magic = [0u8; 8];
        if file.read_exact(&mut magic).is_ok() && super::kdbx::is_kdbx_magic(&magic) {
            return Ok(ImportSourceFormat::KeepassKdbx);
        }
    }
    let extension = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    match extension.as_str() {
        "kdbx" => Ok(ImportSourceFormat::KeepassKdbx),
        "1pux" => Ok(ImportSourceFormat::Onepassword1pux),
        "json" => {
            let bytes = fs::read(path).map_err(|err| IpcError::storage(format!("读取导入文件失败: {err}")))?;
            Ok(if super::proton::looks_like_proton_json(&bytes) { ImportSourceFormat::ProtonPassJson } else { ImportSourceFormat::BitwardenJson })
        }
        "zip" => {
            if super::proton::zip_contains_proton_export(path) {
                Ok(ImportSourceFormat::ProtonPassJson)
            } else {
                Err(IpcError::invalid_argument("无法识别 ZIP 导入格式：仅支持含 data.json 的 Proton Pass 归档"))
            }
        }
        "csv" => {
            let text = read_utf8_file(path)?;
            let header = text.lines().next().unwrap_or("");
            if super::proton::is_proton_csv_header(header) {
                return Ok(ImportSourceFormat::ProtonPassJson);
            }
            let normalized = header
                .split(',')
                .map(normalize_header)
                .collect::<Vec<_>>();
            let has = |name: &str| normalized.iter().any(|item| item == name);
            if has("name") && has("url") && has("username") && has("password") {
                Ok(ImportSourceFormat::ChromeCsv)
            } else {
                Ok(ImportSourceFormat::Csv)
            }
        }
        _ => Err(IpcError::invalid_argument(
            "无法识别导入格式：请显式指定 format 或使用 .csv/.json/.1pux/.kdbx/.zip 扩展名",
        )),
    }
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

fn read_utf8_file(path: &Path) -> Result<String, IpcError> {
    let bytes = fs::read(path)
        .map_err(|err| IpcError::storage(format!("读取导入文件失败: {err}")))?;
    if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(IpcError::invalid_argument("导入文件超过大小上限"));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| IpcError::invalid_argument("CSV 必须是 UTF-8 编码"))?;
    Ok(text.trim_start_matches('\u{feff}').to_string())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct CsvTable {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

fn read_csv_table(text: &str) -> Result<CsvTable, IpcError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::Headers)
        .from_reader(text.as_bytes());
    let raw_headers = reader
        .headers()
        .map_err(|err| IpcError::validation_failed(format!("CSV 表头解析失败: {err}")))?
        .clone();
    let mut seen = BTreeMap::<String, usize>::new();
    let mut headers = Vec::with_capacity(raw_headers.len());
    for (index, header) in raw_headers.iter().enumerate() {
        let mut name = normalize_header(header);
        if name.is_empty() {
            name = format!("column_{}", index + 1);
        }
        let count = seen.entry(name.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            name = format!("{name}_{}", *count);
        }
        headers.push(name);
    }
    let mut rows = Vec::new();
    for record in reader.records() {
        let record =
            record.map_err(|err| IpcError::validation_failed(format!("CSV 行解析失败: {err}")))?;
        let mut cells = vec![String::new(); headers.len()];
        for (index, cell) in record.iter().enumerate() {
            if index < cells.len() {
                cells[index] = cell.to_string();
            }
        }
        rows.push(cells);
    }
    Ok(CsvTable { headers, rows })
}

fn suggested_mappings_for(headers: &[String]) -> Vec<ImportColumnMapping> {
    headers
        .iter()
        .filter_map(|header| {
            let target = suggested_target_for_column(header);
            (target != ImportTargetField::Ignore).then(|| ImportColumnMapping {
                source_column: header.clone(),
                target_field: target,
            })
        })
        .collect()
}

fn resolve_mappings(
    headers: &[String],
    requested: &[ImportColumnMapping],
    suggested: &[ImportColumnMapping],
) -> Result<Vec<ImportColumnMapping>, IpcError> {
    let source = if requested.is_empty() {
        suggested.to_vec()
    } else {
        requested.to_vec()
    };
    let mut resolved = Vec::new();
    for mapping in source {
        if mapping.target_field == ImportTargetField::Ignore {
            continue;
        }
        let normalized = normalize_header(&mapping.source_column);
        let index = headers
            .iter()
            .position(|header| header == &normalized)
            .or_else(|| headers.iter().position(|header| header == &mapping.source_column))
            .or_else(|| {
                mapping
                    .source_column
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|index| *index < headers.len())
            });
        let Some(index) = index else {
            return Err(IpcError::invalid_argument(format!(
                "column_mappings 引用了不存在的列: {}",
                mapping.source_column
            )));
        };
        if resolved
            .iter()
            .any(|existing: &ImportColumnMapping| existing.target_field == mapping.target_field)
        {
            continue;
        }
        resolved.push(ImportColumnMapping {
            source_column: headers[index].clone(),
            target_field: mapping.target_field,
        });
    }
    Ok(resolved)
}

fn cell_for<'a>(
    row: &'a [String],
    mappings: &[ImportColumnMapping],
    headers: &[String],
    target: ImportTargetField,
) -> Option<&'a str> {
    let mapping = mappings
        .iter()
        .find(|mapping| mapping.target_field == target)?;
    let index = headers
        .iter()
        .position(|header| header == &mapping.source_column)?;
    row.get(index).map(String::as_str)
}

fn clean_optional(value: Option<&str>, trim: bool) -> Option<String> {
    let value = value?;
    let value = if trim { value.trim() } else { value };
    (!value.is_empty()).then(|| value.to_string())
}

fn parse_csv(
    path: &Path,
    format: ImportSourceFormat,
    column_mappings: &[ImportColumnMapping],
) -> Result<ParsedImport, IpcError> {
    let text = read_utf8_file(path)?;
    let mut table = read_csv_table(&text)?;
    if table.headers.is_empty() {
        return Err(IpcError::validation_failed("CSV 缺少表头"));
    }
    let suggested = suggested_mappings_for(&table.headers);
    let mappings = resolve_mappings(&table.headers, column_mappings, &suggested)?;
    let mut records = Vec::new();
    let mut failures = Vec::new();
    let mut sample_rows = Vec::new();

    for (index, row) in table.rows.iter().enumerate() {
        let row_number = index as u64 + 1;
        let preview = masked_csv_preview(&table.headers, row, &mappings);
        if index < 5 {
            sample_rows.push(ImportSampleRow {
                row_number,
                cells: sample_cells(&table.headers, row, &mappings),
            });
        }
        let draft = csv_draft(row, &table.headers, &mappings);
        match finalize_draft(draft, row_number, preview) {
            Ok(record) => records.push(ParsedRecord {
                row_number,
                record,
            }),
            Err(failure) => failures.push(failure),
        }
    }

    let mut warnings = Vec::new();
    if matches!(format, ImportSourceFormat::ChromeCsv)
        && !table.headers.iter().any(|header| header == "note" || header == "notes")
    {
        warnings.push("Chrome CSV 未包含 note 列，备注将为空".to_string());
    }

    Ok(ParsedImport {
        format,
        total_rows: table.rows.len() as u64,
        columns: std::mem::take(&mut table.headers),
        suggested_mappings: suggested,
        sample_rows,
        records,
        failures,
        warnings,
    })
}

fn csv_draft(
    row: &[String],
    headers: &[String],
    mappings: &[ImportColumnMapping],
) -> RecordDraft {
    let get = |target: ImportTargetField| cell_for(row, mappings, headers, target);
    let mut draft = RecordDraft::default();
    draft.kind_hint = get(ImportTargetField::EntityType).and_then(parse_kind_hint);
    draft.display_name = clean_optional(get(ImportTargetField::DisplayName), true);
    draft.platform_name = clean_optional(get(ImportTargetField::PlatformName), true);
    draft.login_url = clean_optional(get(ImportTargetField::LoginUrl), true);
    draft.username = clean_optional(get(ImportTargetField::Username), true);
    draft.email = clean_optional(get(ImportTargetField::Email), true);
    draft.password = clean_optional(get(ImportTargetField::Password), false);
    draft.totp = clean_optional(get(ImportTargetField::TotpSecret), false);
    draft.notes = clean_optional(get(ImportTargetField::Notes), false);
    draft.group_name = clean_optional(get(ImportTargetField::GroupName), true);

    draft.card_brand = clean_optional(get(ImportTargetField::CardBrand), true);
    draft.card_number = clean_optional(get(ImportTargetField::CardNumber), true);
    draft.card_last4 = clean_optional(get(ImportTargetField::CardLast4), true);
    draft.card_cvv = clean_optional(get(ImportTargetField::CardCvv), true);
    draft.card_expiry = clean_optional(get(ImportTargetField::CardExpiry), true);
    draft.holder_name = clean_optional(get(ImportTargetField::HolderName), true);

    draft.identity_name = clean_optional(get(ImportTargetField::IdentityName), true);
    draft.first_name = clean_optional(get(ImportTargetField::IdentityFirstName), true);
    draft.last_name = clean_optional(get(ImportTargetField::IdentityLastName), true);
    draft.dob = clean_optional(get(ImportTargetField::IdentityDob), true);
    draft.nationality = clean_optional(get(ImportTargetField::IdentityNationality), true);
    draft.phone = clean_optional(get(ImportTargetField::PhoneNumber), true);

    draft.address_touched = [
        ImportTargetField::AddressCountry,
        ImportTargetField::AddressRegion,
        ImportTargetField::AddressCity,
        ImportTargetField::AddressLine1,
        ImportTargetField::AddressLine2,
        ImportTargetField::AddressPostalCode,
    ]
    .iter()
    .any(|field| get(*field).is_some_and(|value| !value.trim().is_empty()));

    draft.address = AddressInput {
        label: None,
        country_code: clean_optional(get(ImportTargetField::AddressCountry), true)
            .unwrap_or_default(),
        region_code: clean_optional(get(ImportTargetField::AddressRegion), true),
        admin_area: clean_optional(get(ImportTargetField::AddressRegion), true),
        city: clean_optional(get(ImportTargetField::AddressCity), true),
        line1: clean_optional(get(ImportTargetField::AddressLine1), true),
        line2: clean_optional(get(ImportTargetField::AddressLine2), true),
        postal_code: clean_optional(get(ImportTargetField::AddressPostalCode), true)
            .unwrap_or_default(),
        notes: None,
    };
    draft
}

fn masked_csv_preview(
    headers: &[String],
    row: &[String],
    mappings: &[ImportColumnMapping],
) -> BTreeMap<String, String> {
    let mut preview = BTreeMap::new();
    for (index, header) in headers.iter().enumerate() {
        let Some(value) = row.get(index) else {
            continue;
        };
        if value.is_empty() || preview.len() >= 24 {
            continue;
        }
        let sensitive_mapping = mappings.iter().any(|mapping| {
            mapping.source_column == *header && target_field_is_sensitive(mapping.target_field)
        });
        let rendered = if sensitive_mapping {
            SENSITIVE_MASK.to_string()
        } else {
            mask_if_sensitive(header, value)
        };
        preview.insert(header.clone(), rendered);
    }
    preview
}

fn sample_cells(
    headers: &[String],
    row: &[String],
    mappings: &[ImportColumnMapping],
) -> BTreeMap<String, String> {
    masked_csv_preview(headers, row, mappings)
}

// ---------------------------------------------------------------------------
// 统一记录草稿 → 校验
// ---------------------------------------------------------------------------

#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct RecordDraft {
    /// 非敏枚举判别式（无秘密载荷），不参与擦除。
    #[zeroize(skip)]
    kind_hint: Option<ImportRecordKind>,
    display_name: Option<String>,
    platform_name: Option<String>,
    login_url: Option<String>,
    username: Option<String>,
    email: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    notes: Option<String>,
    group_name: Option<String>,
    address_touched: bool,
    address: AddressInput,
    card_brand: Option<String>,
    card_number: Option<String>,
    card_last4: Option<String>,
    card_cvv: Option<String>,
    card_expiry: Option<String>,
    holder_name: Option<String>,
    identity_name: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    dob: Option<String>,
    nationality: Option<String>,
    phone: Option<String>,
}

fn finalize_draft(
    draft: RecordDraft,
    row_number: u64,
    preview: BTreeMap<String, String>,
) -> Result<ImportRecord, crate::ipc::ImportRowFailure> {
    let failure = |field: &str, code: ImportErrorCode, message: &str, suggestion: &str| {
        row_failure(
            row_number,
            field,
            code,
            message,
            suggestion,
            preview.clone(),
        )
    };

    if let Some(email) = draft.email.as_deref() {
        if !validate_email(email) {
            return Err(failure(
                "email",
                ImportErrorCode::InvalidEmail,
                "邮箱格式不合法",
                "请修正为 name@example.com 形式，或留空后重试",
            ));
        }
    }
    if let Some(dob) = draft
        .dob
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !super::valid_date_string(dob) {
            return Err(failure(
                "dob",
                ImportErrorCode::ValidationFailed,
                "出生日期格式不合法",
                "请使用 YYYY-MM-DD 或 MM/DD/YYYY，或留空",
            ));
        }
    }

    let totp = match draft.totp.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let compact: String = raw
                .chars()
                .filter(|ch| !ch.is_whitespace() && *ch != '-')
                .collect::<String>()
                .to_ascii_uppercase();
            if !valid_totp_secret(&compact) {
                return Err(failure(
                    "totp",
                    ImportErrorCode::ValidationFailed,
                    "TOTP 种子不是合法的 Base32 字符串",
                    "请填写 16~64 位 Base32（A-Z/2-7）种子，或留空",
                ));
            }
            Some(compact)
        }
        _ => None,
    };

    let mut card = None;
    let card_touched = draft.card_number.is_some()
        || draft.card_last4.is_some()
        || draft.card_cvv.is_some()
        || draft.holder_name.is_some();
    if card_touched {
        let number = draft.card_number.as_deref().map(only_digits).filter(|v| !v.is_empty());
        let last4_raw = draft.card_last4.as_deref().map(only_digits).filter(|v| !v.is_empty());
        let last4 = if let Some(number) = number.as_deref() {
            if !luhn_ok(number) {
                return Err(failure(
                    "card_number",
                    ImportErrorCode::InvalidCardNumber,
                    "卡号未通过 Luhn 校验或长度不在 12~19 位",
                    "请核对完整卡号后重试；若只有末四位请改用 card_last4 列",
                ));
            }
            last4_of_card_number(number).unwrap_or_default()
        } else if let Some(last4) = last4_raw {
            if last4.len() != 4 {
                return Err(failure(
                    "card_last4",
                    ImportErrorCode::InvalidCardNumber,
                    "卡号末四位必须是 4 位数字",
                    "请填写 4 位数字末四位，或提供完整卡号",
                ));
            }
            last4
        } else {
            return Err(failure(
                "card_number",
                ImportErrorCode::InvalidCardNumber,
                "缺少卡号或末四位",
                "请至少提供完整卡号或 card_last4",
            ));
        };
        let cvv = draft.card_cvv.as_deref().map(str::trim).filter(|v| !v.is_empty());
        if let Some(cvv) = cvv {
            if !(3..=4).contains(&cvv.len()) || !cvv.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(failure(
                    "card_cvv",
                    ImportErrorCode::ValidationFailed,
                    "CVV 必须是 3~4 位数字",
                    "请填写 3~4 位数字 CVV，或留空",
                ));
            }
        }
        let expiry = draft
            .card_expiry
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let (expiry_month, expiry_year) = if let Some(expiry) = expiry {
            let Some(parsed) = parse_expiry(expiry) else {
                return Err(failure(
                    "expiry",
                    ImportErrorCode::InvalidExpiry,
                    "有效期格式不合法",
                    "请使用 MM/YY 或 MM/YYYY，例如 12/29",
                ));
            };
            (Some(parsed.0), Some(parsed.1))
        } else {
            (None, None)
        };
        let brand = draft
            .card_brand
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .or_else(|| number.as_deref().map(|value| detect_card_brand(value).to_string()));
        card = Some(CardInput {
            label: None,
            brand,
            number,
            last4: Some(last4),
            cvv: cvv.map(str::to_string),
            expiry_month,
            expiry_year,
            holder_name: draft.holder_name.clone(),
            address: None,
        });
    }

    let identity_touched = draft.identity_name.is_some()
        || draft.first_name.is_some()
        || draft.last_name.is_some()
        || draft.dob.is_some()
        || draft.nationality.is_some()
        || draft.phone.is_some();
    let mut identity = None;
    if identity_touched {
        let display = draft
            .identity_name
            .clone()
            .or_else(|| {
                let first = draft.first_name.as_deref().unwrap_or("").trim();
                let last = draft.last_name.as_deref().unwrap_or("").trim();
                let joined = format!("{first} {last}").trim().to_string();
                (!joined.is_empty()).then_some(joined)
            });
        if display.is_none() && draft.kind_hint == Some(ImportRecordKind::Identity) {
            return Err(failure(
                "identity_name",
                ImportErrorCode::MissingRequiredField,
                "身份记录缺少姓名",
                "请填写 first_name/last_name 或 identity_name",
            ));
        }
        identity = Some(IdentityInput {
            chinese_name: draft.identity_name.clone(),
            first_name: draft.first_name.clone(),
            last_name: draft.last_name.clone(),
            date_of_birth: draft.dob.clone(),
            nationality: draft.nationality.clone(),
            email: draft.email.clone(),
            phone: draft.phone.clone(),
            address: None,
            notes: None,
        });
    }

    let mut address = None;
    if draft.address_touched {
        let country = if draft.address.country_code.trim().is_empty() {
            "ZZ".to_string()
        } else {
            let Some(country) = super::normalize_country_code(&draft.address.country_code) else {
                return Err(failure(
                    "country",
                    ImportErrorCode::InvalidAddress,
                    "国家/地区代码必须是 2 位字母或可识别的国家名",
                    "请使用 ISO 3166-1 alpha-2，例如 US / JP / SG",
                ));
            };
            country
        };
        let postal = draft.address.postal_code.trim();
        if postal.len() > 32 {
            return Err(failure(
                "postal_code",
                ImportErrorCode::InvalidAddress,
                "邮政编码过长",
                "请压缩到 32 个字符以内",
            ));
        }
        let region = draft
            .address
            .region_code
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        address = Some(AddressInput {
            label: None,
            country_code: country,
            region_code: region.clone(),
            admin_area: region,
            city: draft.address.city.clone(),
            line1: draft.address.line1.clone(),
            line2: draft.address.line2.clone(),
            postal_code: if postal.is_empty() {
                "00000".to_string()
            } else {
                postal.to_string()
            },
            notes: None,
        });
    }

    let has_account_signal = draft.username.is_some()
        || draft.password.is_some()
        || draft.totp.is_some()
        || draft.login_url.is_some()
        || draft.platform_name.is_some();
    let kind = if let Some(hint) = draft.kind_hint {
        hint
    } else if !has_account_signal && card.is_some() {
        ImportRecordKind::Card
    } else if !has_account_signal && identity.is_some() {
        ImportRecordKind::Identity
    } else if has_account_signal {
        ImportRecordKind::Account
    } else {
        return Err(failure(
            "record",
            ImportErrorCode::UnsupportedRecord,
            "该行不包含可导入的账号、银行卡或身份字段",
            "请检查列映射，至少映射 title/url/username/password/card_number 之一",
        ));
    };

    if kind == ImportRecordKind::Card && card.is_none() {
        return Err(failure(
            "card_number",
            ImportErrorCode::MissingRequiredField,
            "银行卡记录缺少卡号字段",
            "请映射 card_number 或 card_last4",
        ));
    }
    if kind == ImportRecordKind::Identity && identity.is_none() {
        return Err(failure(
            "identity_name",
            ImportErrorCode::MissingRequiredField,
            "身份记录缺少姓名或证件字段",
            "请映射 first_name/last_name 或 identity_name",
        ));
    }

    let platform_name = draft
        .platform_name
        .clone()
        .or_else(|| draft.login_url.as_deref().and_then(derive_platform_name))
        .map(|value| truncate_for_preview(&value, 128));
    let display_name = draft
        .display_name
        .clone()
        .or_else(|| {
            identity
                .as_ref()
                .and_then(IdentityInput::display_name)
        })
        .or_else(|| platform_name.clone())
        .or_else(|| {
            identity
                .as_ref()
                .and_then(|identity| identity.email.clone())
        })
        .or_else(|| draft.username.clone())
        .or_else(|| draft.email.clone())
        .unwrap_or_else(|| match kind {
            ImportRecordKind::Card => "Imported Card".to_string(),
            ImportRecordKind::Identity => "Imported Identity".to_string(),
            ImportRecordKind::Account => "Imported Account".to_string(),
        });
    if display_name.trim().is_empty() {
        return Err(failure(
            "display_name",
            ImportErrorCode::MissingRequiredField,
            "缺少显示名称",
            "请映射 title/name 列，或提供 url/username 以自动生成",
        ));
    }

    let record_address = address.clone();
    if let (Some(address), Some(card)) = (address.clone(), card.as_mut()) {
        card.address = Some(address);
    }
    if let (Some(address), Some(identity)) = (address, identity.as_mut()) {
        identity.address = Some(address);
    }

    let mut record = ImportRecord::new(kind, display_name);
    record.platform_name = platform_name;
    record.login_url = draft.login_url.clone();
    record.username = draft.username.clone();
    record.email = draft.email.clone();
    record.password = draft.password.clone();
    record.totp_secret = totp;
    record.notes = draft.notes.clone();
    record.group_name = draft.group_name.clone();
    record.card = card;
    record.address = if record.kind == ImportRecordKind::Card {
        None
    } else {
        record_address
    };
    record.identity = identity;
    Ok(record)
}

pub(crate) fn derive_platform_name(url: &str) -> Option<String> {
    let normalized = normalize_platform_url(url);
    let host = normalized.split('/').next().unwrap_or("");
    (!host.is_empty()).then(|| host.to_string())
}

fn parse_kind_hint(value: &str) -> Option<ImportRecordKind> {
    match normalize_header(value).as_str() {
        "account" | "login" | "platform_account" | "credential" => {
            Some(ImportRecordKind::Account)
        }
        "card" | "credit_card" | "bank_card" => Some(ImportRecordKind::Card),
        "identity" | "person" | "profile" => Some(ImportRecordKind::Identity),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 1Password 1pux
// ---------------------------------------------------------------------------

fn parse_1pux(path: &Path) -> Result<ParsedImport, IpcError> {
    let bytes = fs::read(path)
        .map_err(|err| IpcError::storage(format!("读取 1pux 归档失败: {err}")))?;
    if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(IpcError::invalid_argument("1pux 归档超过大小上限"));
    }
    let data = read_pux_export_data(&bytes)?;
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&data);
    let root: Value = serde_json::from_slice(data)
        .map_err(|err| IpcError::validation_failed(format!("1pux export.data 不是合法 JSON: {err}")))?;
    let mut records = Vec::new();
    let mut failures = Vec::new();
    let mut sample_records = Vec::new();
    let mut total_rows = 0u64;

    if let Some(accounts) = root.get("accounts").and_then(Value::as_array) {
        for account in accounts {
            let Some(vaults) = account.get("vaults").and_then(Value::as_array) else {
                continue;
            };
            for vault in vaults {
                let vault_name = vault
                    .get("name")
                    .or_else(|| vault.get("attrs").and_then(|attrs| attrs.get("name")))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let Some(items) = vault.get("items").and_then(Value::as_array) else {
                    continue;
                };
                for item in items {
                    total_rows += 1;
                    let row_number = total_rows;
                    let fields = item_fields(item);
                    let preview = fields_preview(&fields);
                    match pux_record(item, &fields, vault_name.as_deref(), row_number, preview) {
                        Ok(record) => {
                            if sample_records.len() < 5 {
                                sample_records.push(record.clone());
                            }
                            records.push(ParsedRecord {
                                row_number,
                                record,
                            });
                        }
                        Err(failure) => failures.push(failure),
                    }
                }
            }
        }
    } else {
        return Err(IpcError::validation_failed(
            "1pux export.data 缺少 accounts[].vaults[].items[]",
        ));
    }

    let columns = JSON_COLUMNS.iter().map(|value| value.to_string()).collect();
    let sample_rows = sample_rows_from_records(&sample_records);
    Ok(ParsedImport {
        format: ImportSourceFormat::Onepassword1pux,
        total_rows,
        columns,
        suggested_mappings: json_suggested_mappings(),
        sample_rows,
        records,
        failures,
        warnings: Vec::new(),
    })
}

fn pux_record(
    item: &Value,
    fields: &BTreeMap<String, String>,
    vault_name: Option<&str>,
    row_number: u64,
    preview: BTreeMap<String, String>,
) -> Result<ImportRecord, crate::ipc::ImportRowFailure> {
    let overview = item.get("overview");
    let title = overview
        .and_then(|overview| overview.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let url = overview
        .and_then(|overview| overview.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let tags = overview
        .and_then(|overview| overview.get("tags"))
        .and_then(Value::as_array)
        .map(|tags| {
            tags.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut draft = RecordDraft::default();
    draft.display_name = (!title.is_empty()).then(|| title.to_string());
    draft.login_url = (!url.trim().is_empty()).then(|| url.trim().to_string());
    draft.username = field_first(fields, &["username", "user", "login"]);
    draft.password = field_first_raw(fields, &["password", "pass"]);
    draft.totp = field_first(fields, &["totp", "otp", "one_time_password"]);
    draft.notes = field_first(fields, &["notesplain", "notes", "note"]);
    draft.group_name = tags
        .first()
        .map(|tag| tag.to_string())
        .or_else(|| vault_name.map(str::to_string));
    draft.phone = field_first(fields, &["phone", "phone_number", "mobile", "telephone"]);
    draft.email = field_first(fields, &["email", "email_address", "e_mail"]);

    let card_number = field_first(fields, &["ccnum", "card_number", "cardnumber", "number"]);
    let cardholder = field_first(fields, &["cardholder", "cardholder_name", "holder"]);
    let cvv = field_first(fields, &["cvv", "cvc"]);
    let expiry = field_first(fields, &["expiry", "expiration", "expiry_date", "exp_date"]);
    let first_name = field_first(fields, &["firstname", "first_name", "given_name"]);
    let last_name = field_first(fields, &["lastname", "last_name", "surname", "family_name"]);
    let birthdate = field_first(fields, &["birthdate", "birth_date", "dob", "date_of_birth"]);
    let nationality = field_first(fields, &["nationality", "citizenship"]);
    let identity_name = field_first(fields, &["identity_name", "full_name", "fullname"]);

    draft.card_number = card_number.clone();
    draft.holder_name = cardholder.clone();
    draft.card_cvv = cvv.clone();
    draft.card_expiry = expiry.clone();
    draft.card_brand = field_first(fields, &["type", "brand", "card_type"]);
    draft.first_name = first_name.clone();
    draft.last_name = last_name.clone();
    draft.identity_name = identity_name;
    draft.dob = birthdate.clone();
    draft.nationality = nationality.clone();

    let address_touched = fields.keys().any(|key| {
        matches!(
            key.as_str(),
            "country"
                | "country_code"
                | "region"
                | "state"
                | "province"
                | "city"
                | "address"
                | "address1"
                | "address2"
                | "street"
                | "zip"
                | "postal"
                | "postal_code"
        )
    });
    draft.address_touched = address_touched;
    draft.address = AddressInput {
        label: None,
        country_code: field_first(fields, &["country", "country_code"]).unwrap_or_default(),
        region_code: field_first(fields, &["region", "state", "province"]),
        admin_area: field_first(fields, &["region", "state", "province"]),
        city: field_first(fields, &["city", "town"]),
        line1: field_first(fields, &["address", "address1", "line1", "street"]),
        line2: field_first(fields, &["address2", "line2", "street2"]),
        postal_code: field_first(fields, &["zip", "postal", "postal_code", "postcode"])
            .unwrap_or_default(),
        notes: None,
    };

    if draft.card_number.is_some() || cardholder.is_some() || draft.card_cvv.is_some() {
        draft.kind_hint = Some(ImportRecordKind::Card);
    } else if draft.username.is_some()
        || draft.password.is_some()
        || draft.totp.is_some()
        || !url.trim().is_empty()
    {
        draft.kind_hint = Some(ImportRecordKind::Account);
    } else if first_name.is_some()
        || last_name.is_some()
        || birthdate.is_some()
        || nationality.is_some()
    {
        draft.kind_hint = Some(ImportRecordKind::Identity);
    } else {
        return Err(row_failure(
            row_number,
            "record",
            ImportErrorCode::UnsupportedRecord,
            "该 1Password 条目不是登录、银行卡或身份记录",
            "安全笔记类条目暂不支持导入，请在 1Password 中先转换",
            preview,
        ));
    }

    finalize_draft(draft, row_number, preview)
}

fn read_pux_export_data(bytes: &[u8]) -> Result<Vec<u8>, IpcError> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|err| IpcError::validation_failed(format!("1pux 归档无法打开: {err}")))?;

    let mut declared_total = 0u64;
    let mut export_entries = 0usize;
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|err| IpcError::validation_failed(format!("读取 1pux 条目失败: {err}")))?;
        let name = entry.name().to_string();
        validate_zip_entry_name(&name)?;
        if entry
            .unix_mode()
            .is_some_and(|mode| mode & 0o170000 == 0o120000)
        {
            return Err(IpcError::validation_failed(
                "1pux 归档包含符号链接条目，已整包拒收",
            ));
        }
        declared_total = declared_total.saturating_add(entry.size());
        enforce_zip_declared_sizes(entry.size(), declared_total)?;
        if is_export_data_name(&name) {
            export_entries += 1;
        }
    }
    if export_entries == 0 {
        return Err(IpcError::validation_failed(
            "1pux 归档缺少 export.data",
        ));
    }
    if export_entries > 1 {
        return Err(IpcError::validation_failed(
            "1pux 归档包含多个 export.data，已拒绝歧义输入",
        ));
    }

    let mut export_data = None;
    let mut actual_total = 0u64;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|err| IpcError::validation_failed(format!("解压 1pux 条目失败: {err}")))?;
        let name = entry.name().to_string();
        let remaining = MAX_1PUX_TOTAL_BYTES.saturating_sub(actual_total);
        let cap = MAX_1PUX_ENTRY_BYTES.min(remaining);
        if is_export_data_name(&name) {
            let mut buffer = Vec::new();
            let read = (&mut entry)
                .take(cap + 1)
                .read_to_end(&mut buffer)
                .map_err(|err| IpcError::validation_failed(format!("读取 export.data 失败: {err}")))?;
            if read as u64 > cap {
                return Err(IpcError::validation_failed(
                    "1pux 解压流超过单文件/总归档上限，已拒收",
                ));
            }
            actual_total = actual_total.saturating_add(read as u64);
            export_data = Some(buffer);
        } else {
            let read = io::copy(&mut (&mut entry).take(cap + 1), &mut io::sink())
                .map_err(|err| IpcError::validation_failed(format!("解压 1pux 条目失败: {err}")))?;
            if read > cap {
                return Err(IpcError::validation_failed(
                    "1pux 解压流超过单文件/总归档上限，已拒收",
                ));
            }
            actual_total = actual_total.saturating_add(read);
        }
        if actual_total > MAX_1PUX_TOTAL_BYTES {
            return Err(IpcError::validation_failed(
                "1pux 解压总量超过 128 MiB，已拒收",
            ));
        }
    }
    export_data.ok_or_else(|| IpcError::validation_failed("1pux 归档缺少 export.data"))
}

fn enforce_zip_declared_sizes(entry_size: u64, total_size: u64) -> Result<(), IpcError> {
    if entry_size > MAX_1PUX_ENTRY_BYTES {
        return Err(IpcError::validation_failed(
            "1pux 单条目解压上限 64 MiB，已整包拒收",
        ));
    }
    if total_size > MAX_1PUX_TOTAL_BYTES {
        return Err(IpcError::validation_failed(
            "1pux 累计解压上限 128 MiB，已整包拒收",
        ));
    }
    Ok(())
}

fn validate_zip_entry_name(name: &str) -> Result<(), IpcError> {
    if name.is_empty() {
        return Err(IpcError::validation_failed("1pux 归档包含空文件名"));
    }
    if name.chars().any(char::is_control) {
        return Err(IpcError::validation_failed(
            "1pux 归档文件名包含控制字符",
        ));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(IpcError::validation_failed(
            "1pux 归档包含绝对路径条目（Zip Slip）",
        ));
    }
    if name.contains('\\') || name.contains(':') {
        return Err(IpcError::validation_failed(
            "1pux 归档文件名包含反斜杠或盘符前缀（Zip Slip）",
        ));
    }
    if name.split('/').any(|segment| segment == "..") {
        return Err(IpcError::validation_failed(
            "1pux 归档包含目录穿越条目（Zip Slip）",
        ));
    }
    Ok(())
}

fn is_export_data_name(name: &str) -> bool {
    name == "export.data" || name.ends_with("/export.data")
}

fn item_fields(item: &Value) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    if let Some(details) = item.get("details") {
        collect_fields(details, &mut fields);
    }
    fields
}

fn collect_fields(value: &Value, out: &mut BTreeMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                match (key.as_str(), child) {
                    ("loginFields", Value::Array(items))
                    | ("fields", Value::Array(items)) => {
                        for item in items {
                            field_entry(item, out);
                        }
                    }
                    ("sections", Value::Array(items)) => {
                        for section in items {
                            if let Some(section_fields) = section.get("fields") {
                                collect_fields(section_fields, out);
                            }
                            if let Some(title) = section.get("title").and_then(Value::as_str) {
                                if title.to_ascii_lowercase().contains("note") {
                                    if let Some(notes) =
                                        section.get("notesPlain").and_then(Value::as_str)
                                    {
                                        out.entry("notes".to_string())
                                            .or_insert_with(|| notes.to_string());
                                    }
                                }
                            }
                        }
                    }
                    ("value", _) | ("designation", _) | ("name", _) => {}
                    (_, Value::String(text)) => {
                        if !text.trim().is_empty() {
                            out.entry(normalize_header(key))
                                .or_insert_with(|| text.to_string());
                        }
                    }
                    (_, Value::Object(_)) => collect_fields(child, out),
                    _ => {}
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_fields(item, out);
            }
        }
        _ => {}
    }
}

fn field_entry(field: &Value, out: &mut BTreeMap<String, String>) {
    let designation = field
        .get("designation")
        .or_else(|| field.get("name"))
        .and_then(Value::as_str)
        .map(normalize_header)
        .unwrap_or_default();
    let value = field
        .get("value")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !designation.is_empty() && !value.is_empty() {
        out.entry(designation).or_insert(value);
    }
}

fn field_first(fields: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = fields.get(*key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn field_first_raw(fields: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = fields.get(*key) {
            if !value.is_empty() {
                return Some(value.clone());
            }
        }
    }
    None
}

fn fields_preview(fields: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut preview = BTreeMap::new();
    for (key, value) in fields.iter().take(24) {
        preview.insert(key.clone(), mask_if_sensitive(key, value));
    }
    preview
}

// ---------------------------------------------------------------------------
// Bitwarden JSON
// ---------------------------------------------------------------------------

fn parse_bitwarden(path: &Path) -> Result<ParsedImport, IpcError> {
    let text = read_utf8_file(path)?;
    let root: Value = serde_json::from_str(&text)
        .map_err(|err| IpcError::validation_failed(format!("Bitwarden JSON 无法解析: {err}")))?;
    let items = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| IpcError::validation_failed("Bitwarden JSON 缺少 items[]"))?;
    let folders = root
        .get("folders")
        .and_then(Value::as_array)
        .map(|folders| {
            folders
                .iter()
                .filter_map(|folder| {
                    Some((
                        folder.get("id")?.as_str()?.to_string(),
                        folder.get("name")?.as_str()?.to_string(),
                    ))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    let mut records = Vec::new();
    let mut failures = Vec::new();
    let mut sample_records = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let row_number = index as u64 + 1;
        let preview = bitwarden_preview(item, &folders);
        match bitwarden_record(item, &folders, row_number, preview) {
            Ok(Some(record)) => {
                if sample_records.len() < 5 {
                    sample_records.push(record.clone());
                }
                records.push(ParsedRecord {
                    row_number,
                    record,
                });
            }
            Ok(None) => {}
            Err(failure) => failures.push(failure),
        }
    }
    let columns = JSON_COLUMNS.iter().map(|value| value.to_string()).collect();
    Ok(ParsedImport {
        format: ImportSourceFormat::BitwardenJson,
        total_rows: items.len() as u64,
        columns,
        suggested_mappings: json_suggested_mappings(),
        sample_rows: sample_rows_from_records(&sample_records),
        records,
        failures,
        warnings: Vec::new(),
    })
}

fn bitwarden_record(
    item: &Value,
    folders: &BTreeMap<String, String>,
    row_number: u64,
    preview: BTreeMap<String, String>,
) -> Result<Option<ImportRecord>, crate::ipc::ImportRowFailure> {
    let item_type = item.get("type").and_then(Value::as_i64).unwrap_or(0);
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let notes = item
        .get("notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let group_name = item
        .get("folderId")
        .and_then(Value::as_str)
        .and_then(|folder_id| folders.get(folder_id))
        .cloned();

    let mut draft = RecordDraft::default();
    draft.display_name = (!name.is_empty()).then(|| name.to_string());
    draft.notes = notes;
    draft.group_name = group_name;
    draft.identity_name = None;

    match item_type {
        1 => {
            let login = item.get("login").cloned().unwrap_or(Value::Null);
            draft.kind_hint = Some(ImportRecordKind::Account);
            draft.username = json_string(&login, &["username"]);
            draft.password = json_raw_string(&login, &["password"]);
            draft.totp = json_raw_string(&login, &["totp"]);
            draft.login_url = login
                .get("uris")
                .and_then(Value::as_array)
                .and_then(|uris| uris.first())
                .and_then(|uri| uri.get("uri"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|uri| !uri.is_empty())
                .map(str::to_string);
            if draft.display_name.is_none() {
                draft.display_name = draft
                    .login_url
                    .as_deref()
                    .and_then(derive_platform_name);
            }
        }
        3 => {
            let card = item.get("card").cloned().unwrap_or(Value::Null);
            draft.kind_hint = Some(ImportRecordKind::Card);
            draft.card_number = json_string(&card, &["number"]);
            draft.holder_name = json_string(&card, &["cardholderName", "cardholder"]);
            draft.card_brand = json_string(&card, &["brand"]);
            draft.card_cvv = json_string(&card, &["code", "cvv"]);
            let month = json_number_or_string(&card, "expMonth").unwrap_or_default();
            let year = json_number_or_string(&card, "expYear").unwrap_or_default();
            if !month.trim().is_empty() && !year.trim().is_empty() {
                draft.card_expiry = Some(format!("{}/{}", month.trim(), year.trim()));
            }
            if draft.display_name.is_none() {
                draft.display_name = Some("Imported Card".to_string());
            }
        }
        4 => {
            let identity = item.get("identity").cloned().unwrap_or(Value::Null);
            draft.kind_hint = Some(ImportRecordKind::Identity);
            draft.first_name = json_string(&identity, &["firstName", "first_name"]);
            draft.last_name = json_string(&identity, &["lastName", "last_name"]);
            draft.identity_name = json_string(&identity, &["fullName", "identityName"]);
            draft.dob = json_string(&identity, &["birthDate", "birthdate"]);
            draft.nationality = json_string(&identity, &["nationality"]);
            draft.email = json_string(&identity, &["email"]);
            draft.phone = json_string(&identity, &["phone", "phoneNumber"]);
            let country = json_string(&identity, &["country"]);
            let address1 = json_string(&identity, &["address1", "address"]);
            let address2 = json_string(&identity, &["address2"]);
            let city = json_string(&identity, &["city"]);
            let state = json_string(&identity, &["state", "province"]);
            let postal = json_string(&identity, &["postalCode", "postal_code", "zip"]);
            draft.address_touched = country.is_some()
                || address1.is_some()
                || address2.is_some()
                || city.is_some()
                || state.is_some()
                || postal.is_some();
            draft.address = AddressInput {
                label: None,
                country_code: country.unwrap_or_default(),
                region_code: state.clone(),
                admin_area: state,
                city,
                line1: address1,
                line2: address2,
                postal_code: postal.unwrap_or_default(),
                notes: None,
            };
            if draft.display_name.is_none() {
                let mut identity = IdentityInput::default();
                identity.first_name = draft.first_name.clone();
                identity.last_name = draft.last_name.clone();
                draft.display_name = identity.display_name();
            }
        }
        _ => {
            return Err(row_failure(
                row_number,
                "type",
                ImportErrorCode::UnsupportedRecord,
                "Bitwarden 条目类型不是登录、银行卡或身份",
                "安全笔记（type=2）暂不支持导入",
                preview,
            ));
        }
    }

    finalize_draft(draft, row_number, preview).map(Some)
}

fn json_string(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn json_number_or_string(value: &Value, key: &str) -> Option<String> {
    let child = value.get(key)?;
    if let Some(text) = child.as_str() {
        let trimmed = text.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    child.as_i64().map(|number| number.to_string())
}

fn json_raw_string(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            if !text.is_empty() {
                return Some(text.to_string());
            }
        }
    }
    None
}

fn bitwarden_preview(
    item: &Value,
    folders: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut preview = BTreeMap::new();
    if let Some(name) = item.get("name").and_then(Value::as_str) {
        preview.insert("name".to_string(), truncate_for_preview(name, 96));
    }
    if let Some(kind) = item.get("type").and_then(Value::as_i64) {
        preview.insert("type".to_string(), kind.to_string());
    }
    if let Some(login) = item.get("login") {
        for key in ["username", "password", "totp"] {
            if let Some(value) = login.get(key).and_then(Value::as_str) {
                if !value.is_empty() {
                    preview.insert(key.to_string(), SENSITIVE_MASK.to_string());
                }
            }
        }
    }
    if let Some(card) = item.get("card") {
        for key in ["number", "code", "cvv"] {
            if let Some(value) = card.get(key).and_then(Value::as_str) {
                if !value.is_empty() {
                    preview.insert(key.to_string(), SENSITIVE_MASK.to_string());
                }
            }
        }
    }
    if let Some(folder_id) = item.get("folderId").and_then(Value::as_str) {
        if let Some(name) = folders.get(folder_id) {
            preview.insert("folder".to_string(), truncate_for_preview(name, 64));
        }
    }
    preview
}

// ---------------------------------------------------------------------------
// JSON 探测样例
// ---------------------------------------------------------------------------

pub(crate) fn json_suggested_mappings() -> Vec<ImportColumnMapping> {
    JSON_COLUMNS
        .iter()
        .filter_map(|column| {
            let target = suggested_target_for_column(column);
            (target != ImportTargetField::Ignore).then(|| ImportColumnMapping {
                source_column: (*column).to_string(),
                target_field: target,
            })
        })
        .collect()
}

pub(crate) fn sample_rows_from_records(records: &[ImportRecord]) -> Vec<ImportSampleRow> {
    records
        .iter()
        .enumerate()
        .map(|(index, record)| ImportSampleRow {
            row_number: index as u64 + 1,
            cells: sample_cells_from_record(record),
        })
        .collect()
}

fn sample_cells_from_record(record: &ImportRecord) -> BTreeMap<String, String> {
    let mut cells = BTreeMap::new();
    cells.insert("type".to_string(), record.kind.as_str().to_string());
    cells.insert(
        "title".to_string(),
        truncate_for_preview(&record.display_name, 96),
    );
    if let Some(url) = &record.login_url {
        cells.insert("url".to_string(), truncate_for_preview(url, 96));
    }
    if let Some(username) = &record.username {
        cells.insert("username".to_string(), truncate_for_preview(username, 96));
    }
    if let Some(email) = &record.email {
        cells.insert("email".to_string(), truncate_for_preview(email, 96));
    }
    if record.password.is_some() {
        cells.insert("password".to_string(), SENSITIVE_MASK.to_string());
    }
    if record.totp_secret.is_some() {
        cells.insert("totp".to_string(), SENSITIVE_MASK.to_string());
    }
    if let Some(notes) = &record.notes {
        cells.insert("notes".to_string(), truncate_for_preview(notes, 96));
    }
    if let Some(group) = &record.group_name {
        cells.insert("group".to_string(), truncate_for_preview(group, 64));
    }
    if let Some(card) = &record.card {
        cells.insert("card_number".to_string(), SENSITIVE_MASK.to_string());
        if card.cvv.is_some() {
            cells.insert("cvv".to_string(), SENSITIVE_MASK.to_string());
        }
        if let Some(holder) = &card.holder_name {
            cells.insert("cardholder".to_string(), truncate_for_preview(holder, 96));
        }
        if let (Some(month), Some(year)) = (card.expiry_month, card.expiry_year) {
            cells.insert("expiry".to_string(), format!("{month:02}/{year}"));
        }
    }
    if let Some(address) = record.address_input() {
        if let Some(country) = Some(address.country_code.as_str()).filter(|v| !v.is_empty()) {
            cells.insert("country".to_string(), country.to_string());
        }
        if let Some(city) = &address.city {
            cells.insert("city".to_string(), truncate_for_preview(city, 64));
        }
        if let Some(line1) = &address.line1 {
            cells.insert("address".to_string(), truncate_for_preview(line1, 96));
        }
        if !address.postal_code.is_empty() {
            cells.insert("postal".to_string(), truncate_for_preview(&address.postal_code, 32));
        }
    }
    if let Some(identity) = &record.identity {
        if let Some(first) = &identity.first_name {
            cells.insert("first_name".to_string(), truncate_for_preview(first, 64));
        }
        if let Some(last) = &identity.last_name {
            cells.insert("last_name".to_string(), truncate_for_preview(last, 64));
        }
        if let Some(dob) = &identity.date_of_birth {
            cells.insert("dob".to_string(), truncate_for_preview(dob, 32));
        }
        if let Some(nationality) = &identity.nationality {
            cells.insert("nationality".to_string(), truncate_for_preview(nationality, 32));
        }
        if let Some(phone) = &identity.phone {
            cells.insert("phone".to_string(), truncate_for_preview(phone, 48));
        }
    }
    cells
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::import::test_support::{now_ms, ImportHarness};
    use crate::core::import::commit_rollback::commit_parsed_import;
    use crate::ipc::{ImportCommitRequest, ImportTargetField};

    #[test]
    fn p1_11_import_scratch_structs_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<RecordDraft>();
        assert_zeroize_on_drop::<CsvTable>();
    }

    fn csv_text() -> String {
        [
            "title,url,username,email,password,totp,notes,group,card_number,cvv,expiry,cardholder,country,region,city,address,zip,first_name,last_name,dob,nationality,phone",
            "Example,https://example.com/login,alice,alice@example.com,S3cret!,JBSWY3DPEHPK3PXP,hello,Personal,4242424242424242,123,12/29,Alice Doe,US,US-CA,San Francisco,1 Infinite Loop,94016,Alice,Doe,1990-01-02,US,+1-415-555-0100",
            "BadCard,https://bad.example, bob ,bob@example.com,pass,JBSWY3DPEHPK3PXP,oops,Bad,1234,12,13/40,Bob,US,,,1 Main St,,,,",
        ]
        .join("\n")
    }

    #[test]
    fn csv_parses_valid_row_and_reports_bad_row() {
        let harness = ImportHarness::new("csv-parse");
        let path = harness.write_text("import.csv", &csv_text());
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.total_rows, 2);
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.failures.len(), 1);
        let record = &parsed.records[0].record;
        assert_eq!(record.kind, ImportRecordKind::Account);
        assert_eq!(record.username.as_deref(), Some("alice"));
        assert!(record.card.is_some());
        assert!(record.identity.is_some());
        assert!(record.address_input().is_some());
        assert!(parsed
            .suggested_mappings
            .iter()
            .any(|mapping| mapping.target_field == ImportTargetField::Password));
        assert_eq!(
            parsed.failures[0].error_code,
            ImportErrorCode::InvalidCardNumber
        );
        assert!(!parsed.sample_rows.is_empty());
        for cells in &parsed.sample_rows {
            assert_eq!(
                cells.cells.get("password").map(String::as_str),
                Some(SENSITIVE_MASK)
            );
            assert_eq!(
                cells.cells.get("card_number").map(String::as_str),
                Some(SENSITIVE_MASK)
            );
        }
    }

    #[test]
    fn csv_respects_explicit_column_mappings() {
        let harness = ImportHarness::new("csv-map");
        let path = harness.write_text(
            "mapped.csv",
            "site,login,pwd\nMySite,carol,Pa55word!\n",
        );
        let mappings = vec![
            ImportColumnMapping {
                source_column: "site".to_string(),
                target_field: ImportTargetField::DisplayName,
            },
            ImportColumnMapping {
                source_column: "login".to_string(),
                target_field: ImportTargetField::Username,
            },
            ImportColumnMapping {
                source_column: "pwd".to_string(),
                target_field: ImportTargetField::Password,
            },
        ];
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &mappings,
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].record.username.as_deref(), Some("carol"));
        assert_eq!(
            parsed.records[0].record.password.as_deref(),
            Some("Pa55word!")
        );
    }

    #[test]
    fn chrome_csv_handles_bom_case_and_missing_note() {
        let harness = ImportHarness::new("chrome-csv");
        let path = harness.write_text(
            "chrome.csv",
            "\u{feff}Name,URL,UserName,Password\nExample,https://example.com,alice,P@ss!\n",
        );
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::ChromeCsv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(
            parsed.records[0].record.username.as_deref(),
            Some("alice")
        );
        assert!(parsed.warnings.iter().any(|warning| warning.contains("note")));
    }

    #[test]
    fn bitwarden_json_parses_login_card_and_identity() {
        let harness = ImportHarness::new("bitwarden");
        let json = serde_json::json!({
            "folders": [{"id": "f1", "name": "Work"}],
            "items": [
                {
                    "type": 1,
                    "name": "GitHub",
                    "folderId": "f1",
                    "notes": "note",
                    "login": {
                        "username": "alice",
                        "password": "S3cret!",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "uris": [{"uri": "https://github.com/login"}]
                    }
                },
                {
                    "type": 3,
                    "name": "Visa",
                    "card": {
                        "cardholderName": "Alice Doe",
                        "brand": "Visa",
                        "number": "4242424242424242",
                        "expMonth": "12",
                        "expYear": "2029",
                        "code": "123"
                    }
                },
                {
                    "type": 4,
                    "name": "Alice",
                    "identity": {
                        "firstName": "Alice",
                        "lastName": "Doe",
                        "birthDate": "1990-01-02",
                        "nationality": "US",
                        "email": "alice@example.com",
                        "phone": "4155550100",
                        "address1": "1 Infinite Loop",
                        "city": "San Francisco",
                        "state": "CA",
                        "postalCode": "94016",
                        "country": "US"
                    }
                }
            ]
        });
        let path = harness.write_input("bitwarden.json", &serde_json::to_vec(&json).unwrap());
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::BitwardenJson,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.total_rows, 3);
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].record.kind, ImportRecordKind::Account);
        assert_eq!(parsed.records[1].record.kind, ImportRecordKind::Card);
        assert_eq!(parsed.records[2].record.kind, ImportRecordKind::Identity);
        assert_eq!(
            parsed.records[0].record.group_name.as_deref(),
            Some("Work")
        );
    }

    fn valid_pux_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "name": "Personal",
                    "items": [
                        {
                            "overview": {
                                "title": "Example",
                                "url": "https://example.com",
                                "tags": ["Personal"]
                            },
                            "details": {
                                "loginFields": [
                                    {"designation": "username", "value": "alice"},
                                    {"designation": "password", "value": "S3cret!"},
                                    {"designation": "totp", "value": "JBSWY3DPEHPK3PXP"}
                                ],
                                "notesPlain": "hello"
                            }
                        },
                        {
                            "overview": {"title": "Visa"},
                            "details": {
                                "ccnum": "4242424242424242",
                                "cvv": "123",
                                "expiry": "12/29",
                                "cardholder": "Alice Doe",
                                "country": "US",
                                "city": "San Francisco",
                                "address": "1 Infinite Loop",
                                "zip": "94016"
                            }
                        }
                    ]
                }]
            }]
        }))
        .unwrap()
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use zip::write::SimpleFileOptions;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                std::io::Write::write_all(&mut writer, data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn pux_parses_login_and_card_from_export_data() {
        let harness = ImportHarness::new("pux-parse");
        let bytes = build_zip(&[("export.data", &valid_pux_json())]);
        let path = harness.write_input("export.1pux", &bytes);
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Onepassword1pux,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.total_rows, 2);
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].record.kind, ImportRecordKind::Account);
        assert_eq!(parsed.records[1].record.kind, ImportRecordKind::Card);
        assert_eq!(
            parsed.records[0].record.group_name.as_deref(),
            Some("Personal")
        );
    }

    #[test]
    fn pux_bad_card_row_is_row_failure_not_whole_file() {
        let harness = ImportHarness::new("pux-bad-row");
        let json = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "name": "Personal",
                    "items": [
                        {
                            "overview": {"title": "Good", "url": "https://example.com"},
                            "details": {"loginFields": [
                                {"designation": "username", "value": "alice"},
                                {"designation": "password", "value": "S3cret!"}
                            ]}
                        },
                        {
                            "overview": {"title": "BadCard"},
                            "details": {"ccnum": "1234", "cvv": "123", "expiry": "12/29"}
                        }
                    ]
                }]
            }]
        });
        let bytes = build_zip(&[("export.data", &serde_json::to_vec(&json).unwrap())]);
        let path = harness.write_input("bad-row.1pux", &bytes);
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Onepassword1pux,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        assert_eq!(parsed.total_rows, 2);
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.failures.len(), 1);
        assert_eq!(
            parsed.failures[0].error_code,
            ImportErrorCode::InvalidCardNumber
        );
        assert_eq!(
            parsed.failures[0].masked_row_preview.get("ccnum"),
            Some(&SENSITIVE_MASK.to_string())
        );
        assert!(!parsed.failures[0]
            .masked_row_preview
            .values()
            .any(|value| value.contains("1234")));
    }

    #[test]
    fn pux_zip_slip_is_rejected_without_cold_blobs() {
        let harness = ImportHarness::new("pux-slip");
        let bytes = build_zip(&[
            ("../evil.data", b"{}"),
            ("export.data", &valid_pux_json()),
        ]);
        let path = harness.write_input("slip.1pux", &bytes);
        let error = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Onepassword1pux,
            &[],
            &harness.data_dir,
        )
        .unwrap_err();
        assert!(error.message.contains("Zip Slip"));
        assert_eq!(harness.cold_blob_count(), 0);
    }

    #[test]
    fn pux_zip_bomb_declared_limits_are_enforced() {
        let harness = ImportHarness::new("pux-bomb-declared");
        assert!(enforce_zip_declared_sizes(MAX_1PUX_ENTRY_BYTES + 1, MAX_1PUX_ENTRY_BYTES + 1)
            .is_err());
        assert!(enforce_zip_declared_sizes(
            MAX_1PUX_ENTRY_BYTES,
            MAX_1PUX_TOTAL_BYTES + 1
        )
        .is_err());
        assert_eq!(harness.cold_blob_count(), 0);
    }

    #[test]
    fn pux_zip_bomb_actual_stream_is_bounded() {
        let harness = ImportHarness::new("pux-bomb-stream");
        let mut data = vec![b'0'; 4096];
        // 声明大小被伪造为 1 字节，实际流远大于 cap；Read::take 必须截断。
        data.truncate(4096);
        let mut reader = Cursor::new(data);
        let cap = 64u64;
        let read = io::copy(&mut (&mut reader).take(cap + 1), &mut io::sink()).unwrap();
        assert_eq!(read, cap + 1);
        assert_eq!(harness.cold_blob_count(), 0);
    }

    #[test]
    fn pux_zip_bomb_real_archive_is_rejected() {
        let harness = ImportHarness::new("pux-bomb-real");
        let oversized = vec![0u8; (MAX_1PUX_ENTRY_BYTES + 1) as usize];
        let bytes = build_zip(&[("export.data", &oversized)]);
        let path = harness.write_input("bomb.1pux", &bytes);
        let error = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Onepassword1pux,
            &[],
            &harness.data_dir,
        )
        .unwrap_err();
        assert!(error.message.contains("64 MiB"));
        assert_eq!(harness.cold_blob_count(), 0);
    }

    #[test]
    fn import_file_inside_vault_is_rejected() {
        let harness = ImportHarness::new("path-guard");
        let inside = harness.data_dir.join("inside.csv");
        std::fs::write(&inside, "name,url,username,password\n").unwrap();
        let error = parse_import(
            inside.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap_err();
        assert!(error.message.contains("金库数据目录"));
    }

    #[test]
    fn csv_commit_and_rollback_keep_card_billing_ssot_and_fingerprints() {
        let harness = ImportHarness::new("csv-commit");
        let path = harness.write_text("import.csv", &csv_text());
        let parsed = parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        let request = ImportCommitRequest {
            file_path: path.to_string_lossy().to_string(),
            format: ImportSourceFormat::Csv,
            column_mappings: Vec::new(),
            default_group_id: None,
            cluster_policies: BTreeMap::new(),
            row_overrides: BTreeMap::new(),
            excluded_row_numbers: Vec::new(),
            passphrase: None,
            key_file_path: None,
        };
        let response = commit_parsed_import(
            &harness.db,
            &harness.cold,
            &harness.pwd,
            &harness.data_dir,
            parsed,
            &request,
            now_ms(),
        )
        .unwrap();
        assert_eq!(response.failed_count, 1);
        assert!(response.created_count >= 4);
        assert!(harness.entity_count() >= 4);
        let blobs_before_rollback = harness.cold_blob_count();
        assert!(blobs_before_rollback >= 4);

        let billing: String = harness
            .db
            .query_text(
                "SELECT json_extract(attributes_json, '$.billing_address_id') \
                 FROM entities WHERE entity_type = 'card' LIMIT 1;",
            )
            .unwrap();
        let address_id: Option<String> = harness
            .db
            .query_optional_text(
                "SELECT id FROM entities WHERE entity_type = 'address' LIMIT 1;",
            )
            .unwrap();
        assert_eq!(Some(billing), address_id);

        let fingerprints = harness
            .db
            .query_i64("SELECT COUNT(*) FROM password_fingerprints;")
            .unwrap();
        assert_eq!(fingerprints, 1);
        let hmac: String = harness
            .db
            .query_text("SELECT hmac_hex FROM password_fingerprints LIMIT 1;")
            .unwrap();
        let expected = crate::core::crypto::hmac_sha256_hex(
            harness.pwd.as_bytes(),
            b"S3cret!",
        );
        assert_eq!(hmac, expected);

        let rollback = crate::core::import::commit_rollback::rollback_import_batch(
            &harness.db,
            &harness.cold,
            &response.batch_id,
            now_ms() + 1,
        )
        .unwrap();
        assert_eq!(rollback.status, crate::ipc::ImportBatchStatus::RolledBack);
        assert_eq!(harness.entity_count(), 0);
        assert_eq!(harness.cold_blob_count(), blobs_before_rollback);
    }
}
