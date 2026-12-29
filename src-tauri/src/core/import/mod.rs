//! Phase 3B · 四格式导入向导（CSV / 1Password 1pux / Bitwarden JSON / Chrome CSV）。
//!
//! 安全边界：
//! * 导入文件必须是常规文件且非符号链接/重解析点，且不得位于金库 `data_dir` 内部；
//! * 敏感原文只在内存短暂停留，写入时统一进入 `ColdStore` 加密冷块；
//! * 所有对外预览/失败行均强制掩码密码、TOTP、卡号、CVV；
//! * 关系表写入由 `repo::import_batches` 在单事务内完成。

pub mod commit_rollback;
pub mod disambiguate;
pub mod kdbx;
pub mod parsers;
pub mod proton;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::entities::FingerprintAlgo;
use crate::core::fingerprint;
use crate::ipc::{
    ImportColumnMapping, ImportErrorCode, ImportRowFailure, ImportSourceFormat, ImportTargetField,
    IpcError,
};

/// 对外统一使用的敏感字段掩码。
pub const SENSITIVE_MASK: &str = "••••••••";

/// 导入源文件上限（与 1pux 单文件解压上限一致）。
pub const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// 1pux 单 entry 解压上限。
pub const MAX_1PUX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// 1pux 全归档解压上限。
pub const MAX_1PUX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
/// 即时撤销窗口。
pub const UNDO_WINDOW_MS: i64 = 60_000;

/// 单条导入记录的主实体类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportRecordKind {
    Account,
    Card,
    Identity,
}

impl ImportRecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Card => "card",
            Self::Identity => "identity",
        }
    }
}

/// 解析后的地址输入（允许字段缺失，提交时补全占位）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AddressInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line2: Option<String>,
    pub postal_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl AddressInput {
    /// 统一地址指纹输入（与 `repo::helpers::fill_address_fingerprint` 完全一致）。
    pub fn fingerprint(&self) -> (FingerprintAlgo, String) {
        let parts = [
            self.country_code.as_str(),
            self.region_code.as_deref().unwrap_or(""),
            self.admin_area.as_deref().unwrap_or(""),
            self.city.as_deref().unwrap_or(""),
            self.line1.as_deref().unwrap_or(""),
            self.line2.as_deref().unwrap_or(""),
            self.postal_code.as_str(),
        ];
        let composed = parts
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        let (algo, _normalized, fingerprint) =
            fingerprint::fingerprint_address(&self.country_code, &composed);
        (algo, fingerprint)
    }

}

/// 解析后的银行卡输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CardInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_month: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_year: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressInput>,
}

impl CardInput {
}

/// 解析后的身份输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentityInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chinese_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date_of_birth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nationality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl IdentityInput {
    pub fn display_name(&self) -> Option<String> {
        if let Some(chinese) = self.chinese_name.as_deref().map(str::trim) {
            if !chinese.is_empty() {
                return Some(chinese.to_string());
            }
        }
        let first = self.first_name.as_deref().unwrap_or("").trim();
        let last = self.last_name.as_deref().unwrap_or("").trim();
        let composed = format!("{first} {last}").trim().to_string();
        if composed.is_empty() {
            None
        } else {
            Some(composed)
        }
    }

}

/// 单条规范化导入记录（仍含敏感明文，仅供内存内提交使用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ImportRecord {
    /// 非敏枚举判别式（无秘密载荷），不参与擦除。
    #[zeroize(skip)]
    pub kind: ImportRecordKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<CardInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityInput>,
}

impl ImportRecord {
    pub fn new(kind: ImportRecordKind, display_name: impl Into<String>) -> Self {
        Self {
            kind,
            display_name: display_name.into(),
            platform_name: None,
            login_url: None,
            username: None,
            email: None,
            password: None,
            totp_secret: None,
            notes: None,
            group_name: None,
            card: None,
            address: None,
            identity: None,
        }
    }

    /// 账号主键（规范化平台/URL + 账号/邮箱）。
    pub fn account_key(&self) -> Option<String> {
        let platform = self
            .login_url
            .as_deref()
            .map(normalize_platform_url)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                self.platform_name
                    .as_deref()
                    .map(|value| value.trim().to_ascii_lowercase())
                    .filter(|value| !value.is_empty())
            })?;
        let identity = self
            .username
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .or_else(|| {
                self.email
                    .as_deref()
                    .map(|value| value.trim().to_ascii_lowercase())
                    .filter(|value| !value.is_empty())
            })?;
        Some(format!("{platform}|{identity}"))
    }

    pub fn address_input(&self) -> Option<&AddressInput> {
        self.address
            .as_ref()
            .or_else(|| self.card.as_ref().and_then(|card| card.address.as_ref()))
            .or_else(|| self.identity.as_ref().and_then(|identity| identity.address.as_ref()))
    }

    pub fn person_name(&self) -> Option<String> {
        self.identity
            .as_ref()
            .and_then(IdentityInput::display_name)
            .or_else(|| {
                self.card
                    .as_ref()
                    .and_then(|card| card.holder_name.as_deref())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            })
    }

    pub fn card_last4(&self) -> Option<String> {
        self.card.as_ref().and_then(|card| {
            card.last4
                .as_deref()
                .map(only_digits)
                .filter(|digits| digits.len() == 4)
                .or_else(|| card.number.as_deref().and_then(last4_of_card_number))
        })
    }

    pub fn masked_summary(&self) -> String {
        let mut parts = Vec::new();
        parts.push(self.display_name.clone());
        if let Some(username) = &self.username {
            parts.push(truncate_for_preview(username, 48));
        } else if let Some(email) = &self.email {
            parts.push(truncate_for_preview(email, 48));
        }
        if self.password.is_some() {
            parts.push(format!("password {SENSITIVE_MASK}"));
        }
        if self.totp_secret.is_some() {
            parts.push(format!("totp {SENSITIVE_MASK}"));
        }
        if let Some(card) = &self.card {
            if card.number.is_some() {
                parts.push(format!("card {SENSITIVE_MASK}"));
            }
        }
        if let Some(address) = self.address_input() {
            let city = address.city.as_deref().unwrap_or("");
            if !city.is_empty() {
                parts.push(truncate_for_preview(city, 32));
            }
        }
        parts.join(" · ")
    }
}

/// 解析结果：有效记录 + 失败行 + 探测信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImport {
    pub format: ImportSourceFormat,
    pub total_rows: u64,
    pub columns: Vec<String>,
    pub suggested_mappings: Vec<ImportColumnMapping>,
    pub sample_rows: Vec<crate::ipc::ImportSampleRow>,
    pub records: Vec<ParsedRecord>,
    pub failures: Vec<ImportRowFailure>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRecord {
    pub row_number: u64,
    pub record: ImportRecord,
}

// ---------------------------------------------------------------------------
// 通用校验 / 脱敏 / CSV 安全
// ---------------------------------------------------------------------------

pub fn normalize_header(value: &str) -> String {
    value
        .trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
        .replace([' ', '-', '.'], "_")
}

pub fn suggested_target_for_column(column: &str) -> ImportTargetField {
    let key = normalize_header(column);
    match key.as_str() {
        "name" | "title" | "display_name" | "account_name" | "item_name" => {
            ImportTargetField::DisplayName
        }
        "platform" | "platform_name" | "service" | "site" | "app" => {
            ImportTargetField::PlatformName
        }
        "url" | "website" | "login_url" | "uri" | "link" | "site_url" => {
            ImportTargetField::LoginUrl
        }
        "username" | "user" | "user_name" | "login" | "login_name" | "account" => {
            ImportTargetField::Username
        }
        "email" | "e_mail" | "mail" | "email_address" => ImportTargetField::Email,
        "password" | "pass" | "passwd" | "pwd" => ImportTargetField::Password,
        "totp" | "otp" | "totp_secret" | "otp_secret" | "two_factor" | "2fa" => {
            ImportTargetField::TotpSecret
        }
        "note" | "notes" | "memo" | "comment" | "comments" => ImportTargetField::Notes,
        "group" | "folder" | "vault" | "category" | "collection" => ImportTargetField::GroupName,
        "type" | "entity_type" | "record_type" | "kind" => ImportTargetField::EntityType,
        "card_brand" | "brand" | "card_type" => ImportTargetField::CardBrand,
        "card_number" | "cardnumber" | "card_no" | "cc" | "ccnum" | "number" | "pan" => {
            ImportTargetField::CardNumber
        }
        "card_last4" | "last4" | "last_4" => ImportTargetField::CardLast4,
        "expiry" | "expiration" | "exp" | "expires" | "expiry_date" | "exp_month" => {
            ImportTargetField::CardExpiry
        }
        "cvv" | "cvc" | "security_code" | "card_code" => ImportTargetField::CardCvv,
        "cardholder" | "holder" | "cardholder_name" | "holder_name" => {
            ImportTargetField::HolderName
        }
        "country" | "country_code" | "address_country" => ImportTargetField::AddressCountry,
        "region" | "state" | "province" | "address_region" => ImportTargetField::AddressRegion,
        "city" | "town" | "address_city" => ImportTargetField::AddressCity,
        "address" | "address1" | "address_1" | "line1" | "line_1" | "street" => {
            ImportTargetField::AddressLine1
        }
        "address2" | "address_2" | "line2" | "line_2" | "street2" => {
            ImportTargetField::AddressLine2
        }
        "zip" | "zipcode" | "zip_code" | "postal" | "postal_code" | "postcode" => {
            ImportTargetField::AddressPostalCode
        }
        "first_name" | "firstname" | "given_name" => ImportTargetField::IdentityFirstName,
        "last_name" | "lastname" | "surname" | "family_name" => {
            ImportTargetField::IdentityLastName
        }
        "full_name" | "identity_name" | "person" | "holder_full_name" => {
            ImportTargetField::IdentityName
        }
        "dob" | "birthdate" | "birth_date" | "date_of_birth" => ImportTargetField::IdentityDob,
        "nationality" | "citizenship" => ImportTargetField::IdentityNationality,
        "phone" | "phone_number" | "mobile" | "tel" | "telephone" => ImportTargetField::PhoneNumber,
        "status" | "status_hint" => ImportTargetField::StatusHint,
        _ => ImportTargetField::Ignore,
    }
}

pub fn target_field_is_sensitive(field: ImportTargetField) -> bool {
    matches!(
        field,
        ImportTargetField::Password
            | ImportTargetField::TotpSecret
            | ImportTargetField::CardNumber
            | ImportTargetField::CardLast4
            | ImportTargetField::CardCvv
    )
}

pub fn sensitive_key(key: &str) -> bool {
    let lower = key
        .to_ascii_lowercase()
        .replace(['-', ' '], "_");
    if matches!(lower.as_str(), "cc" | "card" | "pin") {
        return true;
    }
    [
        "password",
        "passwd",
        "pwd",
        "totp",
        "otp_secret",
        "card_number",
        "cardnumber",
        "card_no",
        "cardnum",
        "ccnum",
        "cc_number",
        "card_cvv",
        "cvv",
        "cvc",
        "security_code",
        "credit_card",
        "secret",
        "otp",
        "pan",
        "last4",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn mask_if_sensitive(key: &str, value: &str) -> String {
    if sensitive_key(key) {
        SENSITIVE_MASK.to_string()
    } else {
        truncate_for_preview(value, 96)
    }
}

pub fn truncate_for_preview(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (index, ch) in value.chars().enumerate() {
        if index >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// CSV 公式注入中和：去前导空白后若以危险字符开头，则整串前置单引号。
pub fn neutralize_csv_injection(value: &str) -> String {
    let raw_first_dangerous = value
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, '\t' | '\r' | '\n'));
    let trimmed = value.trim_start_matches(|ch: char| {
        ch.is_whitespace() || matches!(ch, '\u{feff}' | '\u{200b}' | '\u{200c}' | '\u{200d}')
    });
    let dangerous = raw_first_dangerous
        || trimmed.chars().next().is_some_and(|ch| {
            matches!(
                ch,
                '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠' | '\t' | '\r' | '\n'
            )
        });
    if dangerous {
        let mut out = String::with_capacity(value.len() + 1);
        out.push('\'');
        out.push_str(value);
        out
    } else {
        value.to_string()
    }
}

pub fn normalize_country_code(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.len() == 2 && upper.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return Some(upper);
    }
    let mapped = match trimmed.to_ascii_lowercase().as_str() {
        "united states" | "united states of america" | "usa" => "US",
        "united kingdom" | "great britain" | "uk" => "GB",
        "canada" => "CA",
        "china" | "mainland china" => "CN",
        "japan" => "JP",
        "germany" => "DE",
        "france" => "FR",
        "australia" => "AU",
        "singapore" => "SG",
        "hong kong" => "HK",
        "taiwan" => "TW",
        "south korea" | "korea" => "KR",
        "netherlands" => "NL",
        "switzerland" => "CH",
        "spain" => "ES",
        "italy" => "IT",
        "brazil" => "BR",
        "india" => "IN",
        _ => return None,
    };
    Some(mapped.to_string())
}

pub fn validate_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() > 254 || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let mut parts = trimmed.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    !host.is_empty()
        && tld.len() >= 2
        && tld.chars().all(|ch| ch.is_ascii_alphabetic())
        && domain
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
}

pub fn only_digits(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

pub fn luhn_ok(digits: &str) -> bool {
    if !(12..=19).contains(&digits.len())
        || digits.chars().all(|ch| ch == '0')
    {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut digit) = ch.to_digit(10) else {
            return false;
        };
        if double {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
        double = !double;
    }
    sum % 10 == 0
}

pub fn detect_card_brand(number: &str) -> &'static str {
    let digits = only_digits(number);
    let prefix2 = digits.get(..2).and_then(|value| value.parse::<u16>().ok());
    let prefix4 = digits.get(..4).and_then(|value| value.parse::<u16>().ok());
    if digits.starts_with('4') {
        "visa"
    } else if prefix2.is_some_and(|value| (51..=55).contains(&value))
        || prefix4.is_some_and(|value| (2221..=2720).contains(&value))
    {
        "mastercard"
    } else if digits.starts_with("34") || digits.starts_with("37") {
        "amex"
    } else if digits.starts_with("62") {
        "unionpay"
    } else if digits.starts_with("35") {
        "jcb"
    } else if digits.starts_with("6011") || digits.starts_with("65") {
        "discover"
    } else {
        "other"
    }
}

pub fn last4_of_card_number(number: &str) -> Option<String> {
    let digits = only_digits(number);
    (digits.len() >= 4).then(|| digits[digits.len() - 4..].to_string())
}

pub fn parse_expiry(value: &str) -> Option<(u8, u16)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace([' ', '-', '.'], "/");
    let normalized = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    let (month_raw, year_raw) = if let Some((month, year)) = normalized.split_once('/') {
        (month, year)
    } else if normalized.len() == 4 && normalized.chars().all(|ch| ch.is_ascii_digit()) {
        (&normalized[..2], &normalized[2..])
    } else {
        return None;
    };
    let month: u8 = month_raw.parse().ok()?;
    let mut year: u16 = year_raw.parse().ok()?;
    if year < 100 {
        year += 2000;
    }
    if !(1..=12).contains(&month) || !(2000..=2100).contains(&year) {
        return None;
    }
    Some((month, year))
}

pub fn valid_date_string(value: &str) -> bool {
    let parts = value
        .trim()
        .split(['-', '/', '.'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() != 3 || !parts.iter().all(|part| part.chars().all(|ch| ch.is_ascii_digit())) {
        return false;
    }
    let (year, month, day) = if parts[0].len() == 4 {
        (parts[0], parts[1], parts[2])
    } else if parts[2].len() == 4 {
        (parts[2], parts[0], parts[1])
    } else {
        return false;
    };
    let Ok(year) = year.parse::<i32>() else {
        return false;
    };
    let Ok(month) = month.parse::<u32>() else {
        return false;
    };
    let Ok(day) = day.parse::<u32>() else {
        return false;
    };
    (1900..=2100).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

pub fn valid_totp_secret(value: &str) -> bool {
    let compact: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if compact.len() < 8 || compact.len() > 128 {
        return false;
    }
    let unpadded = compact.trim_end_matches('=');
    !unpadded.is_empty()
        && unpadded
            .chars()
            .all(|ch| matches!(ch, 'A'..='Z' | '2'..='7'))
}

pub fn normalize_platform_url(value: &str) -> String {
    let mut text = value.trim().to_ascii_lowercase();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.to_string();
            break;
        }
    }
    if let Some(index) = text.find(['?', '#']) {
        text.truncate(index);
    }
    if let Some(rest) = text.strip_prefix("www.") {
        text = rest.to_string();
    }
    while text.ends_with('/') {
        text.pop();
    }
    text
}

pub fn normalize_person_name(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

// ---------------------------------------------------------------------------
// 导入文件安全校验
// ---------------------------------------------------------------------------

pub fn validate_import_file_path(data_dir: &Path, raw: &str) -> Result<PathBuf, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("导入文件路径不得为空"));
    }
    if let Some(name) = Path::new(trimmed).file_name() {
        if name.to_string_lossy().contains(':') {
            return Err(IpcError::invalid_argument(
                "导入文件名不得包含冒号（拒绝 Windows 备用数据流）",
            ));
        }
    }
    let metadata = fs::symlink_metadata(trimmed)
        .map_err(|err| IpcError::invalid_argument(format!("导入文件不可访问: {err}")))?;
    if metadata.file_type().is_symlink() || metadata_is_reparse(&metadata) {
        return Err(IpcError::invalid_argument(
            "导入文件不得为符号链接或 Windows 重解析点",
        ));
    }
    if !metadata.is_file() {
        return Err(IpcError::invalid_argument("导入路径必须是常规文件"));
    }
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err(IpcError::invalid_argument(format!(
            "导入文件超过 {} MiB 上限",
            MAX_IMPORT_FILE_BYTES / 1024 / 1024
        )));
    }
    let canonical = fs::canonicalize(trimmed)
        .map_err(|err| IpcError::invalid_argument(format!("规范化导入路径失败: {err}")))?;
    let vault_root = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    if path_is_within(&canonical, &vault_root) {
        return Err(IpcError::invalid_argument(
            "导入文件不得位于金库数据目录内部（vault.db / vault.envelope / cold / snapshots）",
        ));
    }
    Ok(canonical)
}

fn path_is_within(child: &Path, parent: &Path) -> bool {
    let child = child.to_string_lossy().to_lowercase();
    let parent = parent.to_string_lossy().to_lowercase();
    child == parent
        || child.starts_with(&format!("{parent}\\"))
        || child.starts_with(&format!("{parent}/"))
}

#[cfg(windows)]
fn metadata_is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn metadata_is_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

// ---------------------------------------------------------------------------
// 失败行构造
// ---------------------------------------------------------------------------

pub fn row_failure(
    row_number: u64,
    field_name: impl Into<String>,
    error_code: ImportErrorCode,
    message: impl Into<String>,
    suggestion: impl Into<String>,
    masked_row_preview: BTreeMap<String, String>,
) -> ImportRowFailure {
    ImportRowFailure {
        row_number,
        field_name: field_name.into(),
        error_code,
        message: message.into(),
        suggestion: suggestion.into(),
        masked_row_preview,
    }
}

// ---------------------------------------------------------------------------
// 共享测试基座
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    use crate::core::crypto::PwdHmacKey;
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;

    pub struct ImportHarness {
        pub root: PathBuf,
        pub data_dir: PathBuf,
        pub input_dir: PathBuf,
        pub output_dir: PathBuf,
        pub db: SqlCipherDb,
        pub cold: ColdStore,
        pub pwd: PwdHmacKey,
    }

    impl ImportHarness {
        pub fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "anchor-vault-import-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let data_dir = root.join("vault");
            let input_dir = root.join("input");
            let output_dir = root.join("output");
            std::fs::create_dir_all(&data_dir).unwrap();
            std::fs::create_dir_all(&input_dir).unwrap();
            std::fs::create_dir_all(&output_dir).unwrap();
            let mut db = SqlCipherDb::open(&data_dir.join("vault.db"), &[9u8; 32]).unwrap();
            db.initialize().unwrap();
            let cold = ColdStore::new(&data_dir, [7u8; 32]).unwrap();
            let pwd = PwdHmacKey::from_bytes([8u8; 32]);
            Self {
                root,
                data_dir,
                input_dir,
                output_dir,
                db,
                cold,
                pwd,
            }
        }

        pub fn write_input(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.input_dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        }

        pub fn write_text(&self, name: &str, text: &str) -> PathBuf {
            self.write_input(name, text.as_bytes())
        }

        pub fn entity_count(&self) -> i64 {
            self.db.query_i64("SELECT COUNT(*) FROM entities;").unwrap()
        }

        pub fn cold_blob_count(&self) -> u64 {
            std::fs::read_dir(self.data_dir.join("cold"))
                .map(|entries| entries.filter_map(Result::ok).count() as u64)
                .unwrap_or(0)
        }
    }

    impl Drop for ImportHarness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    pub fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }
}
