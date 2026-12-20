//! Wave R4-11 · 平台政策动态更新引擎 SQLCipher 加密仓储层。
//!
//! 物理分层铁律：
//! * `upsert_official_policy` 仅更新官方事实层（`official_fact_json`、`evidence_json`、日期与验证戳），
//!   在冲突更新时**严禁触碰 `user_override_json`**；
//! * `set_user_override` 仅更新 `user_override_json` 与 `updated_at`，绝不改写 `official_fact_json`；
//! * 全部 SQL 均使用参数化绑定。

use rusqlite::{params, OptionalExtension, Row};

use crate::core::storage::sqlcipher::SqlCipherDb;

use super::{RepoError, RepoResult};

#[derive(Debug, Clone)]
pub struct PlatformPolicyRecord {
    pub platform_id: String,
    pub display_name: String,
    pub domains_json: String,
    pub official_fact_json: String,
    pub user_override_json: String,
    pub evidence_json: String,
    pub published_date: String,
    pub last_verified_at: i64,
    pub ttl_days: i64,
    pub schema_version: i64,
    pub updated_at: i64,
}

fn map_policy_row(row: &Row<'_>) -> rusqlite::Result<PlatformPolicyRecord> {
    Ok(PlatformPolicyRecord {
        platform_id: row.get(0)?,
        display_name: row.get(1)?,
        domains_json: row.get(2)?,
        official_fact_json: row.get(3)?,
        user_override_json: row.get(4)?,
        evidence_json: row.get(5)?,
        published_date: row.get(6)?,
        last_verified_at: row.get(7)?,
        ttl_days: row.get(8)?,
        schema_version: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

pub fn normalize_platform_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub fn list_policies(db: &SqlCipherDb) -> RepoResult<Vec<PlatformPolicyRecord>> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT platform_id, display_name, domains_json, official_fact_json,
                    user_override_json, evidence_json, published_date, last_verified_at,
                    ttl_days, schema_version, updated_at
             FROM platform_policies
             ORDER BY platform_id ASC;",
        )
        .map_err(|e| RepoError::Storage(format!("查询 platform_policies 失败: {e}")))?;
    let rows = stmt
        .query_map([], map_policy_row)
        .map_err(|e| RepoError::Storage(format!("读取 platform_policies 失败: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(
            item.map_err(|e| RepoError::Storage(format!("解析 platform_policies 行失败: {e}")))?,
        );
    }
    Ok(out)
}

pub fn get_policy(db: &SqlCipherDb, platform_id: &str) -> RepoResult<Option<PlatformPolicyRecord>> {
    let key = normalize_platform_id(platform_id);
    if key.is_empty() {
        return Ok(None);
    }
    db.conn()
        .query_row(
            "SELECT platform_id, display_name, domains_json, official_fact_json,
                    user_override_json, evidence_json, published_date, last_verified_at,
                    ttl_days, schema_version, updated_at
             FROM platform_policies
             WHERE platform_id = ?1;",
            params![key],
            map_policy_row,
        )
        .optional()
        .map_err(|e| RepoError::Storage(format!("查询单个 platform_policy 失败: {e}")))
}

/// 按 `platform_id`、`display_name` 或域名精确/子域匹配政策记录。
pub fn find_policy_by_query(
    db: &SqlCipherDb,
    query: &str,
) -> RepoResult<Option<PlatformPolicyRecord>> {
    let trimmed = query.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(exact) = get_policy(db, &trimmed)? {
        return Ok(Some(exact));
    }

    let stripped_host = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed)
        .split('/')
        .next()
        .unwrap_or(&trimmed)
        .split(':')
        .next()
        .unwrap_or(&trimmed)
        .trim_end_matches('.');

    let all = list_policies(db)?;
    for rec in all {
        if rec.display_name.to_ascii_lowercase() == trimmed {
            return Ok(Some(rec));
        }
        if let Ok(domains) = serde_json::from_str::<Vec<String>>(&rec.domains_json) {
            for d in domains {
                let dl = d.trim().to_ascii_lowercase();
                if dl.is_empty() {
                    continue;
                }
                if stripped_host == dl || stripped_host.ends_with(&format!(".{dl}")) {
                    return Ok(Some(rec));
                }
            }
        }
    }
    Ok(None)
}

/// 仅插入内置离线基线种子（`INSERT OR IGNORE`），不覆盖既有官方更新或用户覆写层。
pub fn seed_policies_if_missing(
    db: &SqlCipherDb,
    seeds: &[PlatformPolicyRecord],
) -> RepoResult<usize> {
    let mut inserted = 0usize;
    for rec in seeds {
        let changed = db
            .conn()
            .execute(
                "INSERT OR IGNORE INTO platform_policies (
                    platform_id, display_name, domains_json, official_fact_json,
                    user_override_json, evidence_json, published_date, last_verified_at,
                    ttl_days, schema_version, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
                params![
                    normalize_platform_id(&rec.platform_id),
                    rec.display_name,
                    rec.domains_json,
                    rec.official_fact_json,
                    rec.user_override_json,
                    rec.evidence_json,
                    rec.published_date,
                    rec.last_verified_at,
                    rec.ttl_days.max(1),
                    rec.schema_version.max(1),
                    rec.updated_at,
                ],
            )
            .map_err(|e| RepoError::Storage(format!("写入平台政策种子失败: {e}")))?;
        inserted += changed;
    }
    Ok(inserted)
}

/// 写入或更新官方政策事实层；在冲突更新时严格保留 `user_override_json` 原值，永不覆盖。
pub fn upsert_official_policy(db: &SqlCipherDb, rec: &PlatformPolicyRecord) -> RepoResult<()> {
    let key = normalize_platform_id(&rec.platform_id);
    if key.is_empty() {
        return Err(RepoError::InvalidArgument("platform_id 不能为空".to_string()));
    }
    db.conn()
        .execute(
            "INSERT INTO platform_policies (
                platform_id, display_name, domains_json, official_fact_json,
                user_override_json, evidence_json, published_date, last_verified_at,
                ttl_days, schema_version, updated_at
             ) VALUES (?1, ?2, ?3, ?4, '{}', ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(platform_id) DO UPDATE SET
                display_name = excluded.display_name,
                domains_json = excluded.domains_json,
                official_fact_json = excluded.official_fact_json,
                evidence_json = excluded.evidence_json,
                published_date = excluded.published_date,
                last_verified_at = excluded.last_verified_at,
                ttl_days = excluded.ttl_days,
                schema_version = excluded.schema_version,
                updated_at = excluded.updated_at;",
            params![
                key,
                rec.display_name,
                rec.domains_json,
                rec.official_fact_json,
                rec.evidence_json,
                rec.published_date,
                rec.last_verified_at,
                rec.ttl_days.max(1),
                rec.schema_version.max(1),
                rec.updated_at,
            ],
        )
        .map_err(|e| RepoError::Storage(format!("更新平台官方政策失败: {e}")))?;
    Ok(())
}

/// 仅写入用户实测经验覆写层（`user_override_json`），绝不触碰 `official_fact_json`。
pub fn update_user_override(
    db: &SqlCipherDb,
    platform_id: &str,
    user_override_json: &str,
    updated_at: i64,
) -> RepoResult<bool> {
    let key = normalize_platform_id(platform_id);
    let changed = db
        .conn()
        .execute(
            "UPDATE platform_policies
             SET user_override_json = ?1, updated_at = ?2
             WHERE platform_id = ?3;",
            params![user_override_json, updated_at, key],
        )
        .map_err(|e| RepoError::Storage(format!("更新用户政策覆写层失败: {e}")))?;
    Ok(changed > 0)
}
