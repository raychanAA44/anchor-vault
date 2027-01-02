//! Wave R4-8 · 统一 AI Provider、脱敏会话与 Trace 审计加密仓储层。
//!
//! 铁律：
//! * 所有用户输入一律参数化绑定；
//! * `ai_providers` 严禁存任何明文 API Key，仅允许 `credential_entity_id` 指针；
//! * `ai_messages` 仅存经 Airlock 脱敏后的 `sanitized_body`；
//! * `ai_traces` 仅记录 `cred_sha256_prefix`（12 hex）与 `airlock_redacted_count`，零明文。

use rusqlite::{params, OptionalExtension, Row};

use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    AiProviderDto, AiProviderProtocol, AiProviderSyncScope, AiProxyMode, AiSessionDto, AiTraceDto,
    UpsertAiProviderRequest,
};

use super::{RepoError, RepoResult};

const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_MAX_TOKENS: u32 = 2048;
const MIN_MAX_TOKENS: u32 = 64;
const MAX_MAX_TOKENS: u32 = 32_768;

fn map_provider_row(row: &Row<'_>) -> rusqlite::Result<AiProviderDto> {
    let protocol_raw: String = row.get(2)?;
    let protocol = AiProviderProtocol::parse_db(&protocol_raw)
        .unwrap_or(AiProviderProtocol::OpenaiCompat);
    let proxy_mode_raw: String = row.get(7)?;
    let sync_scope_raw: String = row.get(14)?;
    Ok(AiProviderDto {
        id: row.get(0)?,
        name: row.get(1)?,
        protocol,
        base_url: row.get(3)?,
        model_id: row.get(4)?,
        fast_model_id: row.get(5)?,
        credential_entity_id: row.get(6)?,
        proxy_mode: AiProxyMode::parse_db(&proxy_mode_raw),
        proxy_url: row.get(8)?,
        timeout_ms: row.get::<_, i64>(9)?.max(MIN_TIMEOUT_MS as i64) as u64,
        max_tokens: row.get::<_, i64>(10)?.max(MIN_MAX_TOKENS as i64) as u32,
        daily_token_limit: row.get::<_, i64>(11)?.max(0) as u64,
        is_default: row.get::<_, i64>(12)? != 0,
        enabled: row.get::<_, i64>(13)? != 0,
        sync_scope: AiProviderSyncScope::parse_db(&sync_scope_raw),
        updated_at: row.get(15)?,
    })
}

fn generate_id(prefix: &str, now_ms: i64) -> RepoResult<String> {
    let mut entropy = [0u8; 8];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| RepoError::Storage(format!("生成随机 ID 失败: {e}")))?;
    let mut hex = String::with_capacity(16);
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("{prefix}_{now_ms}_{hex}"))
}

pub fn list_ai_providers(db: &SqlCipherDb) -> RepoResult<Vec<AiProviderDto>> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, name, protocol, base_url, model_id, fast_model_id, credential_entity_id,
                    proxy_mode, proxy_url, timeout_ms, max_tokens, daily_token_limit,
                    is_default, enabled, sync_scope, updated_at
             FROM ai_providers
             ORDER BY is_default DESC, enabled DESC, updated_at DESC, id ASC;",
        )
        .map_err(|e| RepoError::Storage(format!("查询 ai_providers 失败: {e}")))?;
    let rows = stmt
        .query_map([], map_provider_row)
        .map_err(|e| RepoError::Storage(format!("读取 ai_providers 失败: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| RepoError::Storage(format!("解析 ai_providers 行失败: {e}")))?);
    }
    Ok(out)
}

pub fn get_ai_provider(db: &SqlCipherDb, id: &str) -> RepoResult<Option<AiProviderDto>> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    db.conn()
        .query_row(
            "SELECT id, name, protocol, base_url, model_id, fast_model_id, credential_entity_id,
                    proxy_mode, proxy_url, timeout_ms, max_tokens, daily_token_limit,
                    is_default, enabled, sync_scope, updated_at
             FROM ai_providers WHERE id = ?1;",
            params![trimmed],
            map_provider_row,
        )
        .optional()
        .map_err(|e| RepoError::Storage(format!("查询单个 ai_provider 失败: {e}")))
}

pub fn get_default_ai_provider(db: &SqlCipherDb) -> RepoResult<Option<AiProviderDto>> {
    db.conn()
        .query_row(
            "SELECT id, name, protocol, base_url, model_id, fast_model_id, credential_entity_id,
                    proxy_mode, proxy_url, timeout_ms, max_tokens, daily_token_limit,
                    is_default, enabled, sync_scope, updated_at
             FROM ai_providers
             WHERE enabled = 1 AND is_default = 1
             ORDER BY updated_at DESC
             LIMIT 1;",
            [],
            map_provider_row,
        )
        .optional()
        .map_err(|e| RepoError::Storage(format!("查询默认 ai_provider 失败: {e}")))
}

pub fn upsert_ai_provider(
    db: &SqlCipherDb,
    req: &UpsertAiProviderRequest,
    now_ms: i64,
) -> RepoResult<AiProviderDto> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 96 {
        return Err(RepoError::ValidationFailed(
            "Provider 名称不能为空且长度不得超过 96".to_string(),
        ));
    }
    let base_url = req.base_url.trim().trim_end_matches('/');
    if base_url.is_empty() || base_url.len() > 512 {
        return Err(RepoError::ValidationFailed(
            "Base URL 不能为空且长度不得超过 512".to_string(),
        ));
    }
    let model_id = req.model_id.trim();
    if model_id.is_empty() || model_id.len() > 128 {
        return Err(RepoError::ValidationFailed(
            "Model ID 不能为空且长度不得超过 128".to_string(),
        ));
    }
    let fast_model_id = req
        .fast_model_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let credential_entity_id = req
        .credential_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let proxy_url = req
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if req.proxy_mode == AiProxyMode::HttpConnect && proxy_url.is_none() {
        return Err(RepoError::ValidationFailed(
            "启用 HTTP CONNECT 代理时必须提供 proxy_url".to_string(),
        ));
    }

    let timeout_ms = req
        .timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    let max_tokens = req
        .max_tokens
        .unwrap_or(DEFAULT_MAX_TOKENS)
        .clamp(MIN_MAX_TOKENS, MAX_MAX_TOKENS);
    let daily_token_limit = req.daily_token_limit.unwrap_or(0);

    let id = match req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(existing) => existing.to_string(),
        None => generate_id("aiprov", now_ms)?,
    };

    let conn = db.conn();
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| RepoError::Storage(format!("开启 ai_provider 事务失败: {e}")))?;

    let write_res = (|| -> RepoResult<()> {
        if req.is_default {
            conn.execute("UPDATE ai_providers SET is_default = 0 WHERE id != ?1;", params![&id])
                .map_err(|e| RepoError::Storage(format!("重置默认 ai_provider 失败: {e}")))?;
        }
        conn.execute(
            "INSERT INTO ai_providers (
                id, name, protocol, base_url, model_id, fast_model_id, credential_entity_id,
                proxy_mode, proxy_url, timeout_ms, max_tokens, daily_token_limit,
                is_default, enabled, sync_scope, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                protocol = excluded.protocol,
                base_url = excluded.base_url,
                model_id = excluded.model_id,
                fast_model_id = excluded.fast_model_id,
                credential_entity_id = excluded.credential_entity_id,
                proxy_mode = excluded.proxy_mode,
                proxy_url = excluded.proxy_url,
                timeout_ms = excluded.timeout_ms,
                max_tokens = excluded.max_tokens,
                daily_token_limit = excluded.daily_token_limit,
                is_default = excluded.is_default,
                enabled = excluded.enabled,
                sync_scope = excluded.sync_scope,
                updated_at = excluded.updated_at;",
            params![
                &id,
                name,
                req.protocol.as_str(),
                base_url,
                model_id,
                fast_model_id.as_deref(),
                credential_entity_id.as_deref(),
                req.proxy_mode.as_str(),
                proxy_url.as_deref(),
                timeout_ms as i64,
                max_tokens as i64,
                daily_token_limit as i64,
                if req.is_default { 1i64 } else { 0i64 },
                if req.enabled { 1i64 } else { 0i64 },
                req.sync_scope.as_str(),
                now_ms,
            ],
        )
        .map_err(|e| RepoError::Storage(format!("写入 ai_provider 失败: {e}")))?;
        Ok(())
    })();

    match write_res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| RepoError::Storage(format!("提交 ai_provider 事务失败: {e}")))?;
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(err);
        }
    }

    get_ai_provider(db, &id)?.ok_or_else(|| RepoError::Storage("写入后回读 ai_provider 失败".to_string()))
}

pub fn delete_ai_provider(db: &SqlCipherDb, id: &str) -> RepoResult<bool> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(RepoError::InvalidArgument("provider id 不能为空".to_string()));
    }
    let affected = db
        .conn()
        .execute("DELETE FROM ai_providers WHERE id = ?1;", params![trimmed])
        .map_err(|e| RepoError::Storage(format!("删除 ai_provider 失败: {e}")))?;
    Ok(affected > 0)
}

pub fn create_or_touch_ai_session(
    db: &SqlCipherDb,
    session_id: Option<&str>,
    title: &str,
    provider_id: Option<&str>,
    model_id: Option<&str>,
    now_ms: i64,
) -> RepoResult<String> {
    let id = match session_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(existing) => existing.to_string(),
        None => generate_id("aisess", now_ms)?,
    };
    let clean_title: String = title.trim().chars().take(80).collect();
    let final_title = if clean_title.is_empty() {
        "控制台对话".to_string()
    } else {
        clean_title
    };
    db.conn()
        .execute(
            "INSERT INTO ai_sessions (id, title, provider_id, model_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(id) DO UPDATE SET
                provider_id = COALESCE(excluded.provider_id, ai_sessions.provider_id),
                model_id = COALESCE(excluded.model_id, ai_sessions.model_id),
                updated_at = excluded.updated_at;",
            params![&id, final_title, provider_id, model_id, now_ms],
        )
        .map_err(|e| RepoError::Storage(format!("写入 ai_sessions 失败: {e}")))?;
    Ok(id)
}

pub fn append_sanitized_ai_message(
    db: &SqlCipherDb,
    session_id: &str,
    role: &str,
    sanitized_body: &str,
    airlock_redacted_count: u32,
    now_ms: i64,
) -> RepoResult<String> {
    let msg_id = generate_id("aimsg", now_ms)?;
    db.conn()
        .execute(
            "INSERT INTO ai_messages (id, session_id, role, sanitized_body, airlock_redacted_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            params![
                &msg_id,
                session_id,
                role,
                sanitized_body,
                airlock_redacted_count as i64,
                now_ms
            ],
        )
        .map_err(|e| RepoError::Storage(format!("写入 ai_messages 失败: {e}")))?;
    Ok(msg_id)
}

/// WO-AG-02 · 多轮脱敏回灌记录（仅已脱敏正文；绝不返回原始载荷）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentAiMessage {
    pub role: String,
    pub sanitized_body: String,
    pub airlock_redacted_count: u32,
    pub created_at: i64,
}

/// 取同一会话最近 `limit` 条已脱敏消息，按时间正序返回（最旧在前、最新在后）。
pub fn list_recent_ai_messages(
    db: &SqlCipherDb,
    session_id: &str,
    limit: u32,
) -> RepoResult<Vec<RecentAiMessage>> {
    let cap = limit.clamp(1, 32) as i64;
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT role, sanitized_body, airlock_redacted_count, created_at
             FROM (
                 SELECT rowid AS rid, role, sanitized_body, airlock_redacted_count, created_at
                 FROM ai_messages
                 WHERE session_id = ?1
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?2
             )
             ORDER BY created_at ASC, rid ASC;",
        )
        .map_err(|e| RepoError::Storage(format!("查询 ai_messages 历史失败: {e}")))?;
    let rows = stmt
        .query_map(params![session_id, cap], |row| {
            Ok(RecentAiMessage {
                role: row.get(0)?,
                sanitized_body: row.get(1)?,
                airlock_redacted_count: row.get::<_, i64>(2)?.max(0) as u32,
                created_at: row.get(3)?,
            })
        })
        .map_err(|e| RepoError::Storage(format!("读取 ai_messages 历史失败: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| RepoError::Storage(format!("解析 ai_messages 历史失败: {e}")))?);
    }
    Ok(out)
}

pub fn list_ai_sessions(db: &SqlCipherDb, limit: u32) -> RepoResult<Vec<AiSessionDto>> {
    let cap = limit.clamp(1, 100) as i64;
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT s.id, s.title, s.provider_id, s.model_id,
                    (SELECT COUNT(1) FROM ai_messages m WHERE m.session_id = s.id) AS msg_count,
                    s.created_at, s.updated_at
             FROM ai_sessions s
             ORDER BY s.updated_at DESC
             LIMIT ?1;",
        )
        .map_err(|e| RepoError::Storage(format!("查询 ai_sessions 失败: {e}")))?;
    let rows = stmt
        .query_map(params![cap], |row| {
            Ok(AiSessionDto {
                id: row.get(0)?,
                title: row.get(1)?,
                provider_id: row.get(2)?,
                model_id: row.get(3)?,
                message_count: row.get::<_, i64>(4)?.max(0) as u32,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
            })
        })
        .map_err(|e| RepoError::Storage(format!("读取 ai_sessions 失败: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| RepoError::Storage(format!("解析 ai_sessions 行失败: {e}")))?);
    }
    Ok(out)
}

pub struct NewAiTrace<'a> {
    pub session_id: Option<&'a str>,
    pub provider_id: Option<&'a str>,
    pub protocol: &'a str,
    pub model_id: &'a str,
    pub route_tier: &'a str,
    pub outcome: &'a str,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub latency_ms: u64,
    pub cred_sha256_prefix: Option<&'a str>,
    pub airlock_redacted_count: u32,
    pub detail: &'a str,
    pub created_at: i64,
}

pub fn insert_ai_trace(db: &SqlCipherDb, trace: &NewAiTrace<'_>) -> RepoResult<String> {
    let id = generate_id("aitrc", trace.created_at)?;
    db.conn()
        .execute(
            "INSERT INTO ai_traces (
                id, session_id, provider_id, protocol, model_id, route_tier, outcome,
                prompt_tokens, completion_tokens, total_tokens, latency_ms,
                cred_sha256_prefix, airlock_redacted_count, detail, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);",
            params![
                &id,
                trace.session_id,
                trace.provider_id,
                trace.protocol,
                trace.model_id,
                trace.route_tier,
                trace.outcome,
                trace.prompt_tokens as i64,
                trace.completion_tokens as i64,
                trace.total_tokens as i64,
                trace.latency_ms as i64,
                trace.cred_sha256_prefix,
                trace.airlock_redacted_count as i64,
                trace.detail,
                trace.created_at,
            ],
        )
        .map_err(|e| RepoError::Storage(format!("写入 ai_traces 失败: {e}")))?;
    Ok(id)
}

pub fn sum_provider_tokens_since(
    db: &SqlCipherDb,
    provider_id: &str,
    since_ms: i64,
) -> RepoResult<u64> {
    let total: i64 = db
        .conn()
        .query_row(
            "SELECT COALESCE(SUM(total_tokens), 0)
             FROM ai_traces
             WHERE provider_id = ?1 AND created_at >= ?2;",
            params![provider_id, since_ms],
            |row| row.get(0),
        )
        .map_err(|e| RepoError::Storage(format!("统计每日 Token 消耗失败: {e}")))?;
    Ok(total.max(0) as u64)
}

pub fn list_ai_traces(
    db: &SqlCipherDb,
    provider_id: Option<&str>,
    limit: u32,
) -> RepoResult<Vec<AiTraceDto>> {
    let cap = limit.clamp(1, 200) as i64;
    let map_row = |row: &Row<'_>| -> rusqlite::Result<AiTraceDto> {
        Ok(AiTraceDto {
            id: row.get(0)?,
            session_id: row.get(1)?,
            provider_id: row.get(2)?,
            protocol: row.get(3)?,
            model_id: row.get(4)?,
            route_tier: row.get(5)?,
            outcome: row.get(6)?,
            prompt_tokens: row.get::<_, i64>(7)?.max(0) as u64,
            completion_tokens: row.get::<_, i64>(8)?.max(0) as u64,
            total_tokens: row.get::<_, i64>(9)?.max(0) as u64,
            latency_ms: row.get::<_, i64>(10)?.max(0) as u64,
            cred_sha256_prefix: row.get(11)?,
            airlock_redacted_count: row.get::<_, i64>(12)?.max(0) as u32,
            detail: row.get(13)?,
            created_at: row.get(14)?,
        })
    };

    let mut out = Vec::new();
    if let Some(pid) = provider_id.map(str::trim).filter(|s| !s.is_empty()) {
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, session_id, provider_id, protocol, model_id, route_tier, outcome,
                        prompt_tokens, completion_tokens, total_tokens, latency_ms,
                        cred_sha256_prefix, airlock_redacted_count, detail, created_at
                 FROM ai_traces
                 WHERE provider_id = ?1
                 ORDER BY created_at DESC
                 LIMIT ?2;",
            )
            .map_err(|e| RepoError::Storage(format!("查询 ai_traces 失败: {e}")))?;
        let rows = stmt
            .query_map(params![pid, cap], map_row)
            .map_err(|e| RepoError::Storage(format!("读取 ai_traces 失败: {e}")))?;
        for item in rows {
            out.push(item.map_err(|e| RepoError::Storage(format!("解析 ai_traces 行失败: {e}")))?);
        }
    } else {
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, session_id, provider_id, protocol, model_id, route_tier, outcome,
                        prompt_tokens, completion_tokens, total_tokens, latency_ms,
                        cred_sha256_prefix, airlock_redacted_count, detail, created_at
                 FROM ai_traces
                 ORDER BY created_at DESC
                 LIMIT ?1;",
            )
            .map_err(|e| RepoError::Storage(format!("查询 ai_traces 失败: {e}")))?;
        let rows = stmt
            .query_map(params![cap], map_row)
            .map_err(|e| RepoError::Storage(format!("读取 ai_traces 失败: {e}")))?;
        for item in rows {
            out.push(item.map_err(|e| RepoError::Storage(format!("解析 ai_traces 行失败: {e}")))?);
        }
    }
    Ok(out)
}
