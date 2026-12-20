//! 密码习惯公式（模板加密冷存）与 `password-hmac/v1` 抗撞库指纹。
//!
//! 安全边界：
//! * 模板原文只进 `ColdStore`（`SecretKind::PasswordPattern`），关系表仅存 `SecretRef` 与脱敏提示；
//! * 生成密码与 HMAC 均为内存态，绝不写 SQL 明文列、FTS5 或日志；
//! * 静态模板必须携带动态熵（`{rand_digits:N}` 或 `{salt_hash:N}`），否则拒绝保存。

use rusqlite::types::Type;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::crypto::{self, PwdHmacKey};
use crate::core::entities::{SecretKind, SecretRef};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo::{self, RepoError, RepoResult};
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    BackfillPasswordHmacResponse, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse,
    GeneratePatternPasswordRequest, GeneratePatternPasswordResponse, PasswordPatternSummary,
    UpsertPasswordPatternRequest,
};

pub const HMAC_VERSION: &str = "password-hmac/v1";
pub const BACKFILL_META_KEY: &str = "password_hmac_backfill_v1";

const BUILTIN_TEMPLATE: &str = "{site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}";
const MIN_LENGTH: u8 = 12;
const MIN_CHAR_CLASSES: u8 = 3;
const MAX_REROLLS: u32 = 16;
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedTemplate {
    salt: String,
    template: String,
}

#[derive(Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Prefix(Option<String>),
    SiteCode(usize),
    Sep,
    RandDigits(usize),
    Sym(usize),
    SaltHash(usize),
}

struct PatternSpec {
    segments: Vec<Segment>,
    salt: [u8; 16],
    min_length: u8,
    min_char_classes: u8,
}

// ---------------------------------------------------------------------------
// 模板解析、校验与渲染
// ---------------------------------------------------------------------------

fn parse_template(template: &str) -> RepoResult<Vec<Segment>> {
    if template.trim().is_empty() {
        return Err(RepoError::ValidationFailed(
            "模板不得为空；请使用 {site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}".to_string(),
        ));
    }
    if template.chars().count() > 512 {
        return Err(RepoError::ValidationFailed(
            "模板不得超过 512 个字符".to_string(),
        ));
    }

    let chars: Vec<char> = template.chars().collect();
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] == '{' {
            let Some(end_offset) = chars[index + 1..].iter().position(|ch| *ch == '}') else {
                return Err(RepoError::ValidationFailed(
                    "模板存在未闭合的 { 占位符；请补全 }".to_string(),
                ));
            };
            let end = index + 1 + end_offset;
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            let body: String = chars[index + 1..end].iter().collect();
            segments.push(parse_token(&body)?);
            index = end + 1;
        } else if chars[index] == '}' {
            return Err(RepoError::ValidationFailed(
                "模板存在多余的 }；占位符必须成对闭合".to_string(),
            ));
        } else {
            literal.push(chars[index]);
            index += 1;
        }
    }
    if !literal.is_empty() {
        segments.push(Segment::Literal(literal));
    }

    let token_count = segments
        .iter()
        .filter(|segment| !matches!(segment, Segment::Literal(_)))
        .count();
    if token_count == 0 {
        return Err(RepoError::ValidationFailed(
            "静态模板无任何动态占位符；请至少加入 {rand_digits:N} 或 {salt_hash:N}".to_string(),
        ));
    }
    let has_rand = segments
        .iter()
        .any(|segment| matches!(segment, Segment::RandDigits(_)));
    let has_salt_hash = segments
        .iter()
        .any(|segment| matches!(segment, Segment::SaltHash(_)));
    if !has_rand && !has_salt_hash {
        return Err(RepoError::ValidationFailed(
            "静态模板缺乏动态熵；{rand_digits:N} 与 {salt_hash:N} 至少保留一个".to_string(),
        ));
    }
    Ok(segments)
}

fn parse_token(body: &str) -> RepoResult<Segment> {
    let body = body.trim();
    let (name, argument) = match body.split_once(':') {
        Some((name, argument)) => (name.trim(), Some(argument)),
        None => (body, None),
    };
    match name {
        "prefix" => match argument {
            None => Ok(Segment::Prefix(None)),
            Some(text) if !text.is_empty() => Ok(Segment::Prefix(Some(text.to_string()))),
            Some(_) => Err(RepoError::ValidationFailed(
                "{prefix:...} 的文本不得为空".to_string(),
            )),
        },
        "sep" => {
            if argument.is_some() {
                return Err(RepoError::ValidationFailed(
                    "{sep} 不接受参数".to_string(),
                ));
            }
            Ok(Segment::Sep)
        }
        "site_code" => Ok(Segment::SiteCode(parse_token_len(
            argument, "site_code", 1, 16,
        )?)),
        "rand_digits" => Ok(Segment::RandDigits(parse_token_len(
            argument,
            "rand_digits",
            1,
            32,
        )?)),
        "sym" => Ok(Segment::Sym(parse_token_len(argument, "sym", 1, 16)?)),
        "salt_hash" => Ok(Segment::SaltHash(parse_token_len(
            argument,
            "salt_hash",
            1,
            32,
        )?)),
        other => Err(RepoError::ValidationFailed(format!(
            "未知模板占位符 {{{other}}}；仅支持 {{prefix}} / {{prefix:text}} / {{site_code:N}} / {{sep}} / {{rand_digits:N}} / {{sym:N}} / {{salt_hash:N}}"
        ))),
    }
}

fn parse_token_len(
    argument: Option<&str>,
    token: &str,
    minimum: usize,
    maximum: usize,
) -> RepoResult<usize> {
    let text = argument.ok_or_else(|| {
        RepoError::ValidationFailed(format!("{{{token}:N}} 缺少长度参数 N"))
    })?;
    let value: usize = text.parse().map_err(|_| {
        RepoError::ValidationFailed(format!("{{{token}:N}} 的 N 必须为整数"))
    })?;
    if value == 0 || value > 64 {
        return Err(RepoError::ValidationFailed(format!(
            "{{{token}:N}} 的 N 必须在 1..=64 之间"
        )));
    }
    if value < minimum || value > maximum {
        return Err(RepoError::ValidationFailed(format!(
            "{{{token}:N}} 的 N 必须在 {minimum}..={maximum} 之间"
        )));
    }
    Ok(value)
}

fn validate_pattern(
    segments: &[Segment],
    salt: &[u8; 16],
    min_length: u8,
    min_char_classes: u8,
) -> RepoResult<()> {
    if min_length < MIN_LENGTH {
        return Err(RepoError::ValidationFailed(format!(
            "min_length 不得小于 {MIN_LENGTH}；请提高最小长度"
        )));
    }
    if min_length > 128 {
        return Err(RepoError::ValidationFailed(
            "min_length 不得超过 128".to_string(),
        ));
    }
    if min_char_classes < MIN_CHAR_CLASSES || min_char_classes > 4 {
        return Err(RepoError::ValidationFailed(format!(
            "min_char_classes 必须在 {MIN_CHAR_CLASSES}..=4 之间；请确保模板含大小写/数字/符号"
        )));
    }
    let sample = render_segments(segments, "AnchorVault", salt)?;
    let length = sample.chars().count();
    if length < min_length as usize {
        return Err(RepoError::ValidationFailed(format!(
            "模板最短输出仅 {length} 字符，低于 min_length {min_length}；请增加动态段长度"
        )));
    }
    let classes = char_classes(&sample);
    if classes < min_char_classes {
        return Err(RepoError::ValidationFailed(format!(
            "模板输出仅覆盖 {classes} 类字符，低于 min_char_classes {min_char_classes}；请补充 {{prefix}}/{{site_code:N}}（大小写数字）或 {{sym:N}}（符号）"
        )));
    }
    Ok(())
}

fn render_segments(
    segments: &[Segment],
    site_name: &str,
    salt: &[u8; 16],
) -> RepoResult<String> {
    let site = if site_name.trim().is_empty() {
        "site"
    } else {
        site_name.trim()
    };
    let mut output = String::new();
    for segment in segments {
        match segment {
            Segment::Literal(text) => output.push_str(text),
            Segment::Prefix(None) => output.push_str(&default_prefix(site)),
            Segment::Prefix(Some(text)) => output.push_str(text),
            Segment::SiteCode(length) => output.push_str(&site_code(site, *length)),
            Segment::Sep => {
                let entropy = random_entropy::<1>()?;
                output.push(if entropy[0] & 1 == 0 { '-' } else { '_' });
            }
            Segment::RandDigits(length) => {
                let entropy = random_entropy::<64>()?;
                for index in 0..*length {
                    output.push((b'0' + (entropy[index % 64] % 10)) as char);
                }
            }
            Segment::Sym(length) => {
                let entropy = random_entropy::<64>()?;
                for index in 0..*length {
                    output.push(SYMBOLS[entropy[index % 64] as usize % SYMBOLS.len()] as char);
                }
            }
            Segment::SaltHash(length) => {
                let mut material = Vec::with_capacity(16 + site.len() + 1);
                material.extend_from_slice(salt);
                material.push(b':');
                material.extend_from_slice(site.as_bytes());
                let digest = crypto::sha256_hex(&material);
                output.extend(digest.chars().take(*length));
            }
        }
    }
    Ok(output)
}

fn random_entropy<const N: usize>() -> RepoResult<[u8; N]> {
    crypto::random_bytes::<N>().map_err(|err| RepoError::Storage(err.to_string()))
}

fn default_prefix(site_name: &str) -> String {
    let cleaned: Vec<char> = site_name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(6)
        .collect();
    if cleaned.is_empty() {
        return "Pwd".to_string();
    }
    if !cleaned.iter().any(|ch| ch.is_ascii_alphabetic()) {
        // 纯数字站点名也保证 prefix 至少含大小写字母，避免生成结果类别不足。
        let digits: String = cleaned.iter().take(4).collect();
        return format!("Pwd{digits}");
    }
    let mut output = String::new();
    output.push(cleaned[0].to_ascii_uppercase());
    for ch in cleaned.iter().skip(1) {
        output.push(ch.to_ascii_lowercase());
    }
    output
}

fn site_code(site_name: &str, length: usize) -> String {
    let normalized = site_name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect::<String>();
    let material = if normalized.is_empty() {
        "site".to_string()
    } else {
        normalized
    };
    let digest = crypto::sha256(material.to_ascii_lowercase().as_bytes());
    let upper = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    let lower = b"abcdefghijkmnpqrstuvwxyz";
    let digits = b"23456789";
    let mut output = String::with_capacity(length);
    for index in 0..length {
        let byte = digest[index % digest.len()] as usize;
        output.push(match index % 4 {
            0 => upper[byte % upper.len()] as char,
            1 => lower[byte % lower.len()] as char,
            2 => digits[byte % digits.len()] as char,
            _ => {
                let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
                alphabet[byte % alphabet.len()] as char
            }
        });
    }
    output
}

fn char_classes(value: &str) -> u8 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for ch in value.chars() {
        if ch.is_lowercase() {
            lower = true;
        } else if ch.is_uppercase() {
            upper = true;
        } else if ch.is_ascii_digit() {
            digit = true;
        } else if !ch.is_alphanumeric() {
            symbol = true;
        }
    }
    [lower, upper, digit, symbol]
        .into_iter()
        .filter(|hit| *hit)
        .count() as u8
}

fn masked_hint(segments: &[Segment]) -> String {
    let mut output = String::new();
    let mut literal_pending = false;
    for segment in segments {
        match segment {
            Segment::Literal(text) if !text.is_empty() => {
                if !literal_pending {
                    output.push_str("••••");
                    literal_pending = true;
                }
            }
            Segment::Prefix(_) => {
                literal_pending = false;
                output.push_str("{prefix}");
            }
            Segment::SiteCode(length) => {
                literal_pending = false;
                output.push_str(&format!("{{site_code:{length}}}"));
            }
            Segment::Sep => {
                literal_pending = false;
                output.push_str("{sep}");
            }
            Segment::RandDigits(length) => {
                literal_pending = false;
                output.push_str(&format!("{{rand_digits:{length}}}"));
            }
            Segment::Sym(length) => {
                literal_pending = false;
                output.push_str(&format!("{{sym:{length}}}"));
            }
            Segment::SaltHash(length) => {
                literal_pending = false;
                output.push_str(&format!("{{salt_hash:{length}}}"));
            }
            Segment::Literal(_) => {}
        }
    }
    output
}

// ---------------------------------------------------------------------------
// 冷块封装与读取
// ---------------------------------------------------------------------------

fn seal_template(
    cold: &ColdStore,
    template: &str,
    masked: &str,
) -> RepoResult<SecretRef> {
    let salt: [u8; 16] = random_entropy::<16>()?;
    let sealed = SealedTemplate {
        salt: crypto::hex_encode(&salt),
        template: template.to_string(),
    };
    let payload = serde_json::to_vec(&sealed)
        .map_err(|err| RepoError::Storage(format!("模板序列化失败: {err}")))?;
    let blob = cold
        .put(&payload, Some("application/json"))
        .map_err(RepoError::Storage)?;
    Ok(SecretRef {
        kind: SecretKind::PasswordPattern,
        cold_blob_id: blob.blob_id,
        hint: Some(masked.to_string()),
    })
}

fn unseal_template(cold: &ColdStore, reference: &SecretRef) -> RepoResult<(String, [u8; 16])> {
    if reference.kind != SecretKind::PasswordPattern {
        return Err(RepoError::ValidationFailed(
            "习惯公式引用必须是 password_pattern 冷块".to_string(),
        ));
    }
    let bytes = Zeroizing::new(
        cold.get(&reference.cold_blob_id)
            .map_err(|err| RepoError::NotFound(format!("模板冷块不存在或损坏: {err}")))?,
    );
    let sealed: SealedTemplate = serde_json::from_slice(bytes.as_slice())
        .map_err(|err| RepoError::ValidationFailed(format!("模板冷块 JSON 非法: {err}")))?;
    let salt = hex_decode_16(&sealed.salt).ok_or_else(|| {
        RepoError::ValidationFailed("模板冷块 salt 必须为 16 字节十六进制".to_string())
    })?;
    Ok((sealed.template, salt))
}

fn hex_decode_16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut output = [0u8; 16];
    for index in 0..16 {
        output[index] = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

// ---------------------------------------------------------------------------
// 关系表读写
// ---------------------------------------------------------------------------

const PATTERN_COLUMNS: &str = "id, name, template_ref_json, is_default, min_length, \
     min_char_classes, hmac_version, backfill_completed, created_at, updated_at";

fn map_pattern(row: &Row<'_>) -> rusqlite::Result<PasswordPatternSummary> {
    let template_ref_json: String = row.get(2)?;
    let template_ref: SecretRef = serde_json::from_str(&template_ref_json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, Type::Text, Box::new(err))
    })?;
    Ok(PasswordPatternSummary {
        id: row.get(0)?,
        name: row.get(1)?,
        template_masked_hint: template_ref.hint.clone().unwrap_or_default(),
        template_ref,
        is_default: row.get::<_, i64>(3)? != 0,
        min_length: row.get::<_, i64>(4)? as u8,
        min_char_classes: row.get::<_, i64>(5)? as u8,
        hmac_version: row.get(6)?,
        backfill_completed: row.get::<_, i64>(7)? != 0,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

pub fn list_password_patterns(db: &SqlCipherDb) -> RepoResult<Vec<PasswordPatternSummary>> {
    let mut stmt = db
        .conn()
        .prepare(&format!(
            "SELECT {PATTERN_COLUMNS} FROM password_patterns ORDER BY is_default DESC, updated_at DESC, id ASC;"
        ))
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], map_pattern)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

fn get_pattern(
    conn: &Connection,
    pattern_id: &str,
) -> RepoResult<Option<PasswordPatternSummary>> {
    conn.query_row(
        &format!("SELECT {PATTERN_COLUMNS} FROM password_patterns WHERE id = ?1;"),
        params![pattern_id],
        map_pattern,
    )
    .optional()
    .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

fn backfill_completed(conn: &Connection) -> RepoResult<bool> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![BACKFILL_META_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(value.as_deref() == Some("1"))
}

pub fn upsert_password_pattern(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertPasswordPatternRequest,
) -> RepoResult<PasswordPatternSummary> {
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(RepoError::InvalidArgument(
            "name 必须在 1..=128 个字符之间".to_string(),
        ));
    }
    let min_length = request.min_length.unwrap_or(MIN_LENGTH);
    let min_char_classes = request.min_char_classes.unwrap_or(MIN_CHAR_CLASSES);
    let segments = parse_template(&request.template_plaintext)?;
    let validation_salt: [u8; 16] = random_entropy::<16>()?;
    validate_pattern(&segments, &validation_salt, min_length, min_char_classes)?;
    let masked = masked_hint(&segments);
    let template_ref = seal_template(cold, &request.template_plaintext, &masked)?;
    let template_ref_json = serde_json::to_string(&template_ref)
        .map_err(|err| RepoError::Storage(format!("模板引用序列化失败: {err}")))?;
    let now = now_millis();
    let conn = db.conn();
    let tx = conn
        .unchecked_transaction()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("开启模板事务失败: {err}"))))?;

    let id = match &request.id {
        Some(id) => {
            validate_pattern_id(id)?;
            if get_pattern(&tx, id)?.is_none() {
                return Err(RepoError::NotFound(format!("习惯公式不存在: {id}")));
            }
            id.clone()
        }
        None => new_pattern_id()?,
    };
    let created_at = get_pattern(&tx, &id)?
        .map(|pattern| pattern.created_at)
        .unwrap_or(now);
    if request.is_default {
        tx.execute(
            "UPDATE password_patterns SET is_default = 0 WHERE id <> ?1;",
            params![id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    }
    let completed = backfill_completed(&tx)?;
    tx.execute(
        "INSERT INTO password_patterns (id, name, template_ref_json, is_default, min_length, \
         min_char_classes, hmac_version, backfill_completed, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, \
             template_ref_json = excluded.template_ref_json, is_default = excluded.is_default, \
             min_length = excluded.min_length, min_char_classes = excluded.min_char_classes, \
             hmac_version = excluded.hmac_version, backfill_completed = excluded.backfill_completed, \
             updated_at = excluded.updated_at;",
        params![
            id,
            name,
            template_ref_json,
            if request.is_default { 1 } else { 0 },
            min_length as i64,
            min_char_classes as i64,
            HMAC_VERSION,
            if completed { 1 } else { 0 },
            created_at,
            now,
        ],
    )
    .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    tx.commit()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("提交模板事务失败: {err}"))))?;
    get_pattern(conn, &id)?
        .ok_or_else(|| RepoError::Storage("习惯公式写入后回读失败".to_string()))
}

fn validate_pattern_id(id: &str) -> RepoResult<()> {
    if id.is_empty() || id.len() > 64 {
        return Err(RepoError::InvalidArgument(
            "pattern id 长度必须在 1..=64 之间".to_string(),
        ));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(RepoError::InvalidArgument(
            "pattern id 仅允许 ASCII 字母数字与 _-. ".to_string(),
        ));
    }
    Ok(())
}

fn new_pattern_id() -> RepoResult<String> {
    let bytes = random_entropy::<16>()?;
    Ok(format!("pat_{}", crypto::hex_encode(&bytes)))
}

fn load_pattern_spec(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pattern_id: Option<&str>,
) -> RepoResult<PatternSpec> {
    let row: Option<PasswordPatternSummary> = match pattern_id {
        Some(id) => {
            let pattern = get_pattern(db.conn(), id)?;
            Some(pattern.ok_or_else(|| RepoError::NotFound(format!("习惯公式不存在: {id}")))?)
        }
        None => {
            let conn = db.conn();
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM password_patterns ORDER BY is_default DESC, updated_at DESC, id ASC LIMIT 1;",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            match id {
                Some(id) => get_pattern(conn, &id)?,
                None => None,
            }
        }
    };

    match row {
        Some(pattern) => {
            let (template, salt) = unseal_template(cold, &pattern.template_ref)?;
            let segments = parse_template(&template)?;
            validate_pattern(
                &segments,
                &salt,
                pattern.min_length,
                pattern.min_char_classes,
            )?;
            Ok(PatternSpec {
                segments,
                salt,
                min_length: pattern.min_length,
                min_char_classes: pattern.min_char_classes,
            })
        }
        None => {
            // 全新金库无任何习惯公式：内置合规模板 + 一次性随机盐，保证开箱即用。
            let segments = parse_template(BUILTIN_TEMPLATE)?;
            let salt: [u8; 16] = random_entropy::<16>()?;
            validate_pattern(&segments, &salt, MIN_LENGTH, MIN_CHAR_CLASSES)?;
            Ok(PatternSpec {
                segments,
                salt,
                min_length: MIN_LENGTH,
                min_char_classes: MIN_CHAR_CLASSES,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 生成与撞库校验
// ---------------------------------------------------------------------------

fn generate_checked<F>(
    spec: &PatternSpec,
    site_name: &str,
    mut collides: F,
) -> RepoResult<(String, u32)>
where
    F: FnMut(&str) -> RepoResult<bool>,
{
    let mut rerolls = 0u32;
    loop {
        let candidate = Zeroizing::new(render_segments(&spec.segments, site_name, &spec.salt)?);
        let length = candidate.chars().count();
        if length < spec.min_length as usize {
            return Err(RepoError::ValidationFailed(format!(
                "生成密码长度 {length} 低于 min_length {}",
                spec.min_length
            )));
        }
        let classes = char_classes(candidate.as_str());
        if classes < spec.min_char_classes {
            return Err(RepoError::ValidationFailed(format!(
                "生成密码字符类别 {classes} 低于 min_char_classes {}",
                spec.min_char_classes
            )));
        }
        if !collides(candidate.as_str())? {
            return Ok((candidate.to_string(), rerolls));
        }
        if rerolls >= MAX_REROLLS {
            return Err(RepoError::Conflict(format!(
                "连续 {MAX_REROLLS} 次重掷仍命中既有密码指纹，已拒绝生成"
            )));
        }
        rerolls += 1;
    }
}

pub fn generate_pattern_password(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
    request: &GeneratePatternPasswordRequest,
) -> RepoResult<GeneratePatternPasswordResponse> {
    if request.site_name.trim().is_empty() {
        return Err(RepoError::InvalidArgument("site_name 不得为空".to_string()));
    }
    if request.site_name.chars().count() > 128 {
        return Err(RepoError::InvalidArgument(
            "site_name 不得超过 128 个字符".to_string(),
        ));
    }
    repo::backfill_if_needed(db, cold, pwd_key)?;
    let spec = load_pattern_spec(db, cold, request.pattern_id.as_deref())?;
    let (candidate, collision_rerolls) = generate_checked(&spec, &request.site_name, |value| {
        let hmac_hex = crypto::hmac_sha256_hex(pwd_key.as_bytes(), value.as_bytes());
        let matched = repo::password_hmac_collision(db, &hmac_hex, request.target_entity_id.as_deref())?;
        Ok(!matched.is_empty())
    })?;
    let length = candidate.chars().count().min(u8::MAX as usize) as u8;
    let classes = char_classes(&candidate);
    let sealed_ref = if request.seal_to_cold.unwrap_or(false) {
        let blob = cold
            .put(candidate.as_bytes(), Some("text/plain; charset=utf-8"))
            .map_err(RepoError::Storage)?;
        Some(SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: blob.blob_id,
            hint: Some(format!("{} login", request.site_name.trim())),
        })
    } else {
        None
    };
    Ok(GeneratePatternPasswordResponse {
        generated_password: candidate,
        length,
        char_classes: classes,
        collision_rerolls,
        hmac_version: HMAC_VERSION.to_string(),
        sealed_ref,
    })
}

pub fn check_password_collision(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
    request: &CheckPasswordCollisionRequest,
) -> RepoResult<CheckPasswordCollisionResponse> {
    if request.candidate_password.is_empty() {
        return Err(RepoError::InvalidArgument(
            "candidate_password 不得为空".to_string(),
        ));
    }
    repo::backfill_if_needed(db, cold, pwd_key)?;
    let hmac_hex = crypto::hmac_sha256_hex(
        pwd_key.as_bytes(),
        request.candidate_password.as_bytes(),
    );
    let matched =
        repo::password_hmac_collision(db, &hmac_hex, request.exclude_entity_id.as_deref())?;
    Ok(CheckPasswordCollisionResponse {
        collides: !matched.is_empty(),
        matched_entity_ids: matched,
        hmac_version: HMAC_VERSION.to_string(),
        backfill_completed: backfill_completed(db.conn())?,
    })
}

pub fn backfill_password_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
) -> RepoResult<BackfillPasswordHmacResponse> {
    repo::backfill_password_hmac(db, cold, pwd_key)
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        ChangeSource, DraftField, PlatformAccountAttributes, PlatformAccountStatus, ServiceType,
    };
    use crate::core::storage::sqlcipher::repo;
    use crate::ipc::{CommitRegistrationRequest, UpsertEntityRequest};
    use std::path::PathBuf;

    struct Harness {
        dir: PathBuf,
        db: SqlCipherDb,
        cold: ColdStore,
        key: PwdHmacKey,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-pattern-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[9u8; 32]).unwrap();
            db.initialize().unwrap();
            let cold = ColdStore::new(&dir, [7u8; 32]).unwrap();
            Self {
                dir,
                db,
                cold,
                key: PwdHmacKey::from_bytes([3u8; 32]),
            }
        }

        fn count(&self, table: &str) -> i64 {
            self.db
                .query_i64(&format!("SELECT COUNT(*) FROM {table};"))
                .unwrap()
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn platform_request(name: &str, password_ref: Option<SecretRef>) -> UpsertEntityRequest {
        UpsertEntityRequest {
            id: None,
            display_name: name.to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: crate::core::entities::EntityAttributes::PlatformAccount(
                PlatformAccountAttributes {
                    platform_name: name.to_string(),
                    service_type: ServiceType::SocialCustom,
                    login_url: None,
                    login_method: None,
                    primary_email_id: None,
                    handle: None,
                    password_ref,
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
                    notes: None,
                },
            ),
            change_source: Some(ChangeSource::ManualEdit),
            note: None,
        }
    }

    fn seal_password(h: &Harness, value: &str) -> SecretRef {
        let blob = h.cold.put(value.as_bytes(), Some("text/plain")).unwrap();
        SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: blob.blob_id,
            hint: None,
        }
    }

    #[test]
    fn static_and_weak_templates_are_rejected() {
        let h = Harness::new("reject");
        let base = UpsertPasswordPatternRequest {
            id: None,
            name: "weak".to_string(),
            template_plaintext: "StaticOnlyPrefix-2026".to_string(),
            is_default: true,
            min_length: Some(12),
            min_char_classes: Some(3),
        };
        let err = upsert_password_pattern(&h.db, &h.cold, &base).unwrap_err();
        assert!(matches!(err, RepoError::ValidationFailed(_)));

        let mut unknown = base.clone();
        unknown.template_plaintext = "{unknown:4}{rand_digits:8}".to_string();
        assert!(matches!(
            upsert_password_pattern(&h.db, &h.cold, &unknown),
            Err(RepoError::ValidationFailed(_))
        ));

        let mut short = base.clone();
        short.template_plaintext = "{site_code:2}{rand_digits:2}".to_string();
        short.min_length = Some(11);
        assert!(matches!(
            upsert_password_pattern(&h.db, &h.cold, &short),
            Err(RepoError::ValidationFailed(_))
        ));

        let mut weak_classes = base.clone();
        weak_classes.template_plaintext = "{rand_digits:16}".to_string();
        weak_classes.min_char_classes = Some(3);
        assert!(matches!(
            upsert_password_pattern(&h.db, &h.cold, &weak_classes),
            Err(RepoError::ValidationFailed(_))
        ));
    }

    #[test]
    fn template_is_sealed_in_cold_store_and_never_plaintext_in_db() {
        let h = Harness::new("seal");
        let template = "Acme-{site_code:4}-{rand_digits:6}-{sym:2}-{salt_hash:4}";
        let summary = upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "Default".to_string(),
                template_plaintext: template.to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        assert_eq!(summary.template_ref.kind, SecretKind::PasswordPattern);
        assert!(summary.template_masked_hint.contains("{site_code:4}"));
        assert!(!summary.template_masked_hint.contains("Acme"));
        assert!(h.cold.get(&summary.template_ref.cold_blob_id).is_ok());

        let stored: String = h
            .db
            .query_text("SELECT template_ref_json FROM password_patterns LIMIT 1;")
            .unwrap();
        assert!(!stored.contains("Acme-"));
        assert!(stored.contains("••••"));
        let raw_db = std::fs::read(h.dir.join("vault.db")).unwrap();
        assert!(!raw_db.windows(4).any(|window| window == b"Acme"));

        let sealed = h.cold.get(&summary.template_ref.cold_blob_id).unwrap();
        let sealed_text = String::from_utf8(sealed).unwrap();
        let parsed: SealedTemplate = serde_json::from_str(&sealed_text).unwrap();
        assert_eq!(parsed.template, template);
        assert_eq!(parsed.salt.len(), 32);
    }

    #[test]
    fn generation_meets_policy_and_rerolls_on_collision() {
        let h = Harness::new("generate");
        upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "Default".to_string(),
                template_plaintext: "{prefix:Acme}{sep}{site_code:4}{rand_digits:6}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(16),
                min_char_classes: Some(4),
            },
        )
        .unwrap();

        let generated = generate_pattern_password(
            &h.db,
            &h.cold,
            &h.key,
            &GeneratePatternPasswordRequest {
                pattern_id: None,
                site_name: "Oracle".to_string(),
                target_entity_id: None,
                seal_to_cold: Some(true),
            },
        )
        .unwrap();
        assert!(generated.length >= 16);
        assert!(generated.char_classes >= 3);
        assert_eq!(generated.hmac_version, HMAC_VERSION);
        assert!(generated.sealed_ref.is_some());

        let spec = load_pattern_spec(&h.db, &h.cold, None).unwrap();
        let mut attempts = 0u32;
        let (password, rerolls) = generate_checked(&spec, "Oracle", |_| {
            attempts += 1;
            Ok(attempts <= 2)
        })
        .unwrap();
        assert_eq!(rerolls, 2);
        assert!(password.chars().count() >= 16);

        let err = generate_checked(&spec, "Oracle", |_| Ok(true)).unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
    }

    #[test]
    fn backfill_populates_fingerprints_and_marks_completion() {
        let h = Harness::new("backfill");
        upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "Default".to_string(),
                template_plaintext: "{site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        let reference = seal_password(&h, "LegacySecret#2026");
        repo::upsert_entity(
            &h.db,
            &h.cold,
            &platform_request("Legacy", Some(reference)),
        )
        .unwrap();

        let response = backfill_password_hmac(&h.db, &h.cold, &h.key).unwrap();
        assert!(response.scanned_blobs >= 1);
        assert!(response.inserted_fingerprints >= 1);
        assert!(response.backfill_completed);
        assert_eq!(response.hmac_version, HMAC_VERSION);

        let count: i64 = h
            .db
            .query_i64(&format!(
                "SELECT COUNT(*) FROM password_fingerprints WHERE hmac_version = '{HMAC_VERSION}';"
            ))
            .unwrap();
        assert!(count >= 1);
        let patterns_done: i64 = h
            .db
            .query_i64("SELECT COUNT(*) FROM password_patterns WHERE backfill_completed = 0;")
            .unwrap();
        assert_eq!(patterns_done, 0);
        let meta: String = h
            .db
            .query_text(&format!(
                "SELECT value FROM _meta WHERE key = '{BACKFILL_META_KEY}';"
            ))
            .unwrap();
        assert_eq!(meta, "1");

        // 幂等：第二次不重复插入，但完成标记保持。
        let second = backfill_password_hmac(&h.db, &h.cold, &h.key).unwrap();
        assert_eq!(second.inserted_fingerprints, 0);
        assert!(second.backfill_completed);
        repo::backfill_if_needed(&h.db, &h.cold, &h.key).unwrap();
    }

    #[test]
    fn backfill_with_missing_active_blob_stays_incomplete_and_retries() {
        let h = Harness::new("backfill-retry");
        upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "Default".to_string(),
                template_plaintext: "{site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        let reference = seal_password(&h, "RetrySecret#2026");
        let blob_id = reference.cold_blob_id.clone();
        repo::upsert_entity(
            &h.db,
            &h.cold,
            &platform_request("Retry", Some(reference)),
        )
        .unwrap();

        // 模拟活动口令冷块损坏/丢失：本次回填必须失败且不得写完成标记。
        assert!(h.cold.delete_blob(&blob_id).unwrap());
        let failed = backfill_password_hmac(&h.db, &h.cold, &h.key).unwrap();
        assert!(!failed.backfill_completed);
        assert_eq!(
            h.db.query_i64(&format!(
                "SELECT COUNT(*) FROM _meta WHERE key = '{BACKFILL_META_KEY}';"
            ))
            .unwrap(),
            0
        );
        repo::backfill_if_needed(&h.db, &h.cold, &h.key).unwrap();
        assert_eq!(
            h.db.query_i64("SELECT COUNT(*) FROM password_patterns WHERE backfill_completed = 0;")
                .unwrap(),
            1,
            "失败后必须保持可重试状态"
        );

        // 冷块恢复（内容寻址会重建同一 blob_id）后，下一次回填应成功收口。
        h.cold
            .put(b"RetrySecret#2026", Some("application/octet-stream"))
            .unwrap();
        let repaired = backfill_password_hmac(&h.db, &h.cold, &h.key).unwrap();
        assert!(repaired.backfill_completed);
        assert_eq!(
            h.db.query_i64(&format!(
                "SELECT COUNT(*) FROM _meta WHERE key = '{BACKFILL_META_KEY}';"
            ))
            .unwrap(),
            1
        );
        assert_eq!(
            h.db.query_i64("SELECT COUNT(*) FROM password_patterns WHERE backfill_completed = 0;")
                .unwrap(),
            0
        );
    }

    #[test]
    fn transaction_time_recheck_rejects_collision_on_upsert() {
        let h = Harness::new("tx-upsert");
        let reference = seal_password(&h, "CollisionSecret#2026");
        repo::upsert_entity_with_pwd_hmac(
            &h.db,
            &h.cold,
            &platform_request("A", Some(reference.clone())),
            &h.key,
        )
        .unwrap();
        let err = repo::upsert_entity_with_pwd_hmac(
            &h.db,
            &h.cold,
            &platform_request("B", Some(reference)),
            &h.key,
        )
        .unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
    }

    #[test]
    fn transaction_time_recheck_rejects_collision_on_commit_registration() {
        let h = Harness::new("tx-commit");
        let reference = seal_password(&h, "DraftCollision#2026");
        // 先落地一个使用同密码的其他平台账号。
        repo::upsert_entity_with_pwd_hmac(
            &h.db,
            &h.cold,
            &platform_request("ExistingPlatform", Some(reference.clone())),
            &h.key,
        )
        .unwrap();

        let draft = repo::save_registration_draft(
            &h.db,
            &h.cold,
            &crate::ipc::SaveRegistrationDraftRequest {
                id: None,
                title: "Register NewPlatform".to_string(),
                target_platform_name: "NewPlatform".to_string(),
                platform_entity_id: None,
                status: None,
                checklist: crate::core::entities::Checklist::empty(),
                form_mode: crate::core::entities::FormMode::Basic,
                fields: vec![DraftField {
                    key: "password".to_string(),
                    value_masked: Some("••••••".to_string()),
                    value_ref: Some(reference),
                    source: crate::core::entities::SourceTag::Manual,
                    locked: None,
                }],
                password_policy: None,
                temp_assets: Vec::new(),
                receipt: None,
                risk_tier: None,
            },
        )
        .unwrap();
        let err = repo::commit_registration_with_pwd_hmac(
            &h.db,
            &h.cold,
            &CommitRegistrationRequest {
                draft_id: draft.id,
                promote_temp_asset_ids: Vec::new(),
                archive_remaining_temp_assets: false,
                group_id: None,
                ip_snapshot: None,
                note: None,
                waiver_tokens: Vec::new(),
            },
            &h.key,
        )
        .unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
        let promoted: i64 = h
            .db
            .query_i64("SELECT COUNT(*) FROM registration_drafts WHERE status = 'promoted';")
            .unwrap();
        assert_eq!(promoted, 0);
    }

    #[test]
    fn only_one_default_pattern_survives_upsert_transaction() {
        let h = Harness::new("default");
        let first = upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "First".to_string(),
                template_plaintext: "{site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        let second = upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: None,
                name: "Second".to_string(),
                template_plaintext: "{prefix}{site_code:4}{sep}{rand_digits:6}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        let defaults: i64 = h
            .db
            .query_i64("SELECT COUNT(*) FROM password_patterns WHERE is_default = 1;")
            .unwrap();
        assert_eq!(defaults, 1);
        let list = list_password_patterns(&h.db).unwrap();
        assert_eq!(list[0].id, second.id);
        assert!(list[0].is_default);
        assert!(!list.iter().find(|pattern| pattern.id == first.id).unwrap().is_default);

        let updated = upsert_password_pattern(
            &h.db,
            &h.cold,
            &UpsertPasswordPatternRequest {
                id: Some(first.id.clone()),
                name: "First Updated".to_string(),
                template_plaintext: "{site_code:4}{sep}{rand_digits:8}{sym:2}{salt_hash:4}"
                    .to_string(),
                is_default: true,
                min_length: Some(12),
                min_char_classes: Some(3),
            },
        )
        .unwrap();
        assert!(updated.is_default);
        let defaults: i64 = h
            .db
            .query_i64("SELECT COUNT(*) FROM password_patterns WHERE is_default = 1;")
            .unwrap();
        assert_eq!(defaults, 1);
    }

    #[test]
    fn no_pattern_vault_uses_builtin_fallback() {
        let h = Harness::new("fallback");
        let generated = generate_pattern_password(
            &h.db,
            &h.cold,
            &h.key,
            &GeneratePatternPasswordRequest {
                pattern_id: None,
                site_name: "Cloudflare".to_string(),
                target_entity_id: None,
                seal_to_cold: Some(false),
            },
        )
        .unwrap();
        assert!(generated.length >= 12);
        assert!(generated.char_classes >= 3);
        assert!(generated.sealed_ref.is_none());
        assert_eq!(h.count("password_patterns"), 0);
    }
}
