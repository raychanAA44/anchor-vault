//! Wave R6-3A · `http_acl_rules` 每客户端/每实体 HTTP 三维 ACL 持久化仓储。
//!
//! 安全口径：
//! * 所有输入参数化绑定，禁止字符串拼接；
//! * `client_id` 非空（支持具体客户端或通配 `"*"`），`entity_id = None` 表示无实体约束的通配规则；
//! * 写入强校验 `allowed_methods` 白名单与 `allowed_path_prefixes` 防穿越规范化；
//! * `approval_mode` 严格落 `each | session | auto_readonly`（见 `HttpApprovalMode::from_db_str/as_db_str`）；
//! * 同一 `(client_id, entity_id)` 通过事务内查重收敛为单条规则；
//! * 审计链与数据变更同事务：删除严格「先写 audit_chain_events，后删记录」。

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::json;

use crate::core::audit_chain::append_audit_event;
use crate::core::mcp_server::http_proxy::{
    methods_contain_write, normalize_http_path_prefix, ApprovalTier, HttpApprovalMode,
    STANDING_FORBIDDEN_FOR_MUTATION, ALLOWED_HTTP_METHODS, DEFAULT_HTTP_READONLY_METHODS,
};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    DeleteHttpAclRuleResponse, HttpAclRuleDto, ListHttpAclRulesQuery, UpsertHttpAclRuleRequest,
};

use super::{RepoError, RepoResult};

const RULE_COLUMNS: &str = "id, client_id, entity_id, allowed_methods_json, \
    allowed_path_prefixes_json, approval_mode, updated_at";
const AUDIT_ACTOR: &str = "ipc_http_acl";
const MAX_CLIENT_ID_LEN: usize = 128;
const MAX_ENTITY_ID_LEN: usize = 128;
const MAX_RULE_ID_LEN: usize = 160;
const MAX_LIST_ITEMS: usize = 128;
const MAX_PREFIX_LEN: usize = 512;

fn normalize_client_id(raw: &str) -> RepoResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RepoError::ValidationFailed(
            "client_id 不能为空".to_string(),
        ));
    }
    if trimmed.len() > MAX_CLIENT_ID_LEN {
        return Err(RepoError::ValidationFailed(format!(
            "client_id 长度不得超过 {MAX_CLIENT_ID_LEN}"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(RepoError::ValidationFailed(
            "client_id 不得包含控制字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_entity_id(raw: Option<&str>) -> RepoResult<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > MAX_ENTITY_ID_LEN {
        return Err(RepoError::ValidationFailed(format!(
            "entity_id 长度不得超过 {MAX_ENTITY_ID_LEN}"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(RepoError::ValidationFailed(
            "entity_id 不得包含控制字符".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn normalize_rule_id(raw: &str) -> RepoResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RepoError::ValidationFailed("id 不能为空".to_string()));
    }
    if trimmed.len() > MAX_RULE_ID_LEN {
        return Err(RepoError::ValidationFailed(format!(
            "id 长度不得超过 {MAX_RULE_ID_LEN}"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RepoError::ValidationFailed(
            "id 不得包含空白或控制字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_allowed_methods(raw: &[String]) -> RepoResult<Vec<String>> {
    if raw.len() > MAX_LIST_ITEMS {
        return Err(RepoError::ValidationFailed(format!(
            "allowed_methods 条目数不得超过 {MAX_LIST_ITEMS}"
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let upper = item.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return Err(RepoError::ValidationFailed(
                "allowed_methods 不得包含空方法名".to_string(),
            ));
        }
        if !ALLOWED_HTTP_METHODS.contains(&upper.as_str()) {
            return Err(RepoError::ValidationFailed(format!(
                "allowed_methods 含不支持的 HTTP 方法: {item}"
            )));
        }
        if !out.contains(&upper) {
            out.push(upper);
        }
    }
    if out.is_empty() {
        out = DEFAULT_HTTP_READONLY_METHODS
            .iter()
            .map(|method| (*method).to_string())
            .collect();
    }
    Ok(out)
}

fn normalize_allowed_path_prefixes(raw: &[String]) -> RepoResult<Vec<String>> {
    if raw.len() > MAX_LIST_ITEMS {
        return Err(RepoError::ValidationFailed(format!(
            "allowed_path_prefixes 条目数不得超过 {MAX_LIST_ITEMS}"
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        if item.len() > MAX_PREFIX_LEN {
            return Err(RepoError::ValidationFailed(format!(
                "allowed_path_prefixes 单条长度不得超过 {MAX_PREFIX_LEN}"
            )));
        }
        let normalized = normalize_http_path_prefix(item).map_err(|err| {
            RepoError::ValidationFailed(format!(
                "allowed_path_prefixes 非法 ({item}): {}",
                err.message
            ))
        })?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if out.is_empty() {
        out.push("/".to_string());
    }
    Ok(out)
}

fn normalize_approval_mode(raw: Option<&str>) -> RepoResult<HttpApprovalMode> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(HttpApprovalMode::EachWrite);
    };
    HttpApprovalMode::from_db_str(trimmed).ok_or_else(|| {
        RepoError::ValidationFailed(
            "approval_mode 仅支持 each / session / auto_readonly".to_string(),
        )
    })
}

fn encode_json_array(items: &[String]) -> RepoResult<String> {
    serde_json::to_string(items)
        .map_err(|err| RepoError::Storage(format!("序列化 HTTP ACL JSON 数组失败: {err}")))
}

fn parse_string_array(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<serde_json::Value>>(raw)
        .map(|items| {
            items
                .into_iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn map_rule_row(row: &Row<'_>) -> rusqlite::Result<HttpAclRuleDto> {
    let methods_json: String = row.get(3)?;
    let prefixes_json: String = row.get(4)?;
    let mode_raw: String = row.get(5)?;
    let mut allowed_methods = parse_string_array(&methods_json);
    if allowed_methods.is_empty() {
        allowed_methods = DEFAULT_HTTP_READONLY_METHODS
            .iter()
            .map(|method| (*method).to_string())
            .collect();
    }
    let mut allowed_path_prefixes = parse_string_array(&prefixes_json);
    if allowed_path_prefixes.is_empty() {
        allowed_path_prefixes.push("/".to_string());
    }
    Ok(HttpAclRuleDto {
        id: row.get(0)?,
        client_id: row.get(1)?,
        entity_id: row.get(2)?,
        allowed_methods,
        allowed_path_prefixes,
        approval_mode: HttpApprovalMode::from_db_str_or_each(&mode_raw)
            .as_db_str()
            .to_string(),
        updated_at: row.get(6)?,
    })
}

fn generate_id(prefix: &str, now_ms: i64) -> RepoResult<String> {
    let mut entropy = [0u8; 8];
    getrandom::getrandom(&mut entropy)
        .map_err(|err| RepoError::Storage(format!("生成 HTTP ACL 规则随机 ID 失败: {err}")))?;
    let mut hex = String::with_capacity(16);
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("{prefix}_{now_ms}_{hex}"))
}

fn ensure_entity_exists(conn: &Connection, entity_id: &str) -> RepoResult<()> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Storage(format!("校验实体存在失败: {err}")))?;
    if found.is_none() {
        return Err(RepoError::NotFound(format!("实体不存在: {entity_id}")));
    }
    Ok(())
}

fn load_rule_by_id(conn: &Connection, rule_id: &str) -> RepoResult<Option<HttpAclRuleDto>> {
    let sql = format!("SELECT {RULE_COLUMNS} FROM http_acl_rules WHERE id = ?1 LIMIT 1;");
    conn.query_row(&sql, params![rule_id], map_rule_row)
        .optional()
        .map_err(|err| RepoError::Storage(format!("查询 HTTP ACL 规则失败: {err}")))
}

fn find_rule_by_pair(
    conn: &Connection,
    client_id: &str,
    entity_id: Option<&str>,
) -> RepoResult<Option<HttpAclRuleDto>> {
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM http_acl_rules \
         WHERE client_id = ?1 AND entity_id IS ?2 \
         ORDER BY updated_at DESC, id ASC LIMIT 1;"
    );
    conn.query_row(&sql, params![client_id, entity_id], map_rule_row)
        .optional()
        .map_err(|err| RepoError::Storage(format!("查询 (client_id, entity_id) 规则失败: {err}")))
}

/// 列出持久化规则，支持按 `client_id` / `entity_id` 精确过滤。
pub fn list_http_acl_rules(
    db: &SqlCipherDb,
    query: Option<&ListHttpAclRulesQuery>,
) -> RepoResult<Vec<HttpAclRuleDto>> {
    let client_filter = query
        .and_then(|q| q.client_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let entity_filter = query
        .and_then(|q| q.entity_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM http_acl_rules \
         WHERE (?1 IS NULL OR client_id = ?1) \
           AND (?2 IS NULL OR entity_id = ?2) \
         ORDER BY client_id ASC, entity_id IS NULL ASC, entity_id ASC, updated_at DESC, id ASC;"
    );
    let conn = db.conn();
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| RepoError::Storage(format!("准备列出 HTTP ACL 规则失败: {err}")))?;
    let rows = stmt
        .query_map(
            params![client_filter.as_deref(), entity_filter.as_deref()],
            map_rule_row,
        )
        .map_err(|err| RepoError::Storage(format!("查询 HTTP ACL 规则列表失败: {err}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| RepoError::Storage(format!("解析 HTTP ACL 规则失败: {err}")))?);
    }
    Ok(out)
}

/// 优先级查表：精确 `(client_id, entity_id)` > 精确 `(client_id, None)` >
/// 通配 `("*", entity_id)` > 通配 `("*", None)`。
pub fn find_http_acl_rule_for_client_entity(
    db: &SqlCipherDb,
    client_id: &str,
    entity_id: &str,
) -> RepoResult<Option<HttpAclRuleDto>> {
    let client = client_id.trim();
    if client.is_empty() {
        return Err(RepoError::InvalidArgument("client_id 不能为空".to_string()));
    }
    let entity = entity_id.trim();
    if entity.is_empty() {
        return Err(RepoError::InvalidArgument("entity_id 不能为空".to_string()));
    }
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM http_acl_rules \
         WHERE (client_id = ?1 OR client_id = '*') \
           AND (entity_id = ?2 OR entity_id IS NULL) \
         ORDER BY CASE \
             WHEN client_id = ?1 AND entity_id = ?2 THEN 0 \
             WHEN client_id = ?1 AND entity_id IS NULL THEN 1 \
             WHEN client_id = '*' AND entity_id = ?2 THEN 2 \
             ELSE 3 END, \
           updated_at DESC, id ASC LIMIT 1;"
    );
    db.conn()
        .query_row(&sql, params![client, entity], map_rule_row)
        .optional()
        .map_err(|err| RepoError::Storage(format!("解析 HTTP ACL 优先级规则失败: {err}")))
}

/// 新增或更新规则；同一 `(client_id, entity_id)` 事务内唯一收敛，并写入 `http_acl_upsert` 审计事件。
pub fn upsert_http_acl_rule(
    db: &SqlCipherDb,
    request: &UpsertHttpAclRuleRequest,
    now_ms: i64,
) -> RepoResult<HttpAclRuleDto> {
    if now_ms < 0 {
        return Err(RepoError::InvalidArgument(
            "now_ms 必须 >= 0".to_string(),
        ));
    }
    let client_id = normalize_client_id(&request.client_id)?;
    let entity_id = normalize_entity_id(request.entity_id.as_deref())?;
    let methods = normalize_allowed_methods(&request.allowed_methods)?;
    let prefixes = normalize_allowed_path_prefixes(&request.allowed_path_prefixes)?;
    let approval_mode = normalize_approval_mode(request.approval_mode.as_deref())?;
    let explicit_standing_tier = request
        .approval_mode
        .as_deref()
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("standing"));
    if explicit_standing_tier
        && approval_mode.approval_tier() == ApprovalTier::Standing
        && methods_contain_write(&methods)
    {
        return Err(RepoError::ValidationFailed(format!(
            "{STANDING_FORBIDDEN_FOR_MUTATION}: 含写方法的 http_acl 规则禁止置为 standing 档位"
        )));
    }
    let approval_db = approval_mode.as_db_str();
    let methods_json = encode_json_array(&methods)?;
    let prefixes_json = encode_json_array(&prefixes)?;
    let requested_id = match request
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => Some(normalize_rule_id(id)?),
        None => None,
    };

    let conn = db.conn();
    let tx = conn
        .unchecked_transaction()
        .map_err(|err| RepoError::Storage(format!("开启 http_acl_upsert 事务失败: {err}")))?;
    if let Some(eid) = entity_id.as_deref() {
        ensure_entity_exists(&tx, eid)?;
    }
    let existing_by_id = match requested_id.as_deref() {
        Some(id) => load_rule_by_id(&tx, id)?,
        None => None,
    };
    let existing_by_pair = find_rule_by_pair(&tx, &client_id, entity_id.as_deref())?;
    let (rule_id, is_update) = match (&existing_by_id, &existing_by_pair, requested_id.as_deref()) {
        (Some(by_id), Some(by_pair), _) if by_id.id != by_pair.id => {
            return Err(RepoError::Conflict(format!(
                "同一 (client_id, entity_id) 已存在规则 {}，与 id={} 冲突",
                by_pair.id, by_id.id
            )));
        }
        (Some(by_id), _, _) => (by_id.id.clone(), true),
        (None, Some(by_pair), _) => (by_pair.id.clone(), true),
        (None, None, Some(id)) => (id.to_string(), false),
        (None, None, None) => (generate_id("acl", now_ms)?, false),
    };

    if is_update {
        let changed = tx
            .execute(
                "UPDATE http_acl_rules SET client_id = ?1, entity_id = ?2, \
                 allowed_methods_json = ?3, allowed_path_prefixes_json = ?4, \
                 approval_mode = ?5, updated_at = ?6 WHERE id = ?7;",
                params![
                    client_id.as_str(),
                    entity_id.as_deref(),
                    methods_json.as_str(),
                    prefixes_json.as_str(),
                    approval_db,
                    now_ms,
                    rule_id.as_str(),
                ],
            )
            .map_err(|err| RepoError::Storage(format!("更新 http_acl_rules 失败: {err}")))?;
        if changed != 1 {
            return Err(RepoError::Conflict(format!(
                "HTTP ACL 规则 {rule_id} 并发更新冲突"
            )));
        }
    } else {
        tx.execute(
            "INSERT INTO http_acl_rules (id, client_id, entity_id, allowed_methods_json, \
             allowed_path_prefixes_json, approval_mode, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            params![
                rule_id.as_str(),
                client_id.as_str(),
                entity_id.as_deref(),
                methods_json.as_str(),
                prefixes_json.as_str(),
                approval_db,
                now_ms,
            ],
        )
        .map_err(|err| RepoError::Storage(format!("写入 http_acl_rules 失败: {err}")))?;
    }

    let saved = load_rule_by_id(&tx, &rule_id)?
        .ok_or_else(|| RepoError::Storage("写入 HTTP ACL 规则后回读失败".to_string()))?;
    let summary = json!({
        "rule_id": &saved.id,
        "client_id": &saved.client_id,
        "entity_id": &saved.entity_id,
        "allowed_methods": &saved.allowed_methods,
        "allowed_path_prefixes": &saved.allowed_path_prefixes,
        "approval_mode": &saved.approval_mode,
        "updated_at": saved.updated_at,
    });
    append_audit_event(
        &tx,
        "http_acl_upsert",
        AUDIT_ACTOR,
        Some(&saved.id),
        &summary,
        now_ms,
    )
    .map_err(|err| RepoError::Storage(format!("http_acl_upsert 审计链写入失败: {}", err.message)))?;
    tx.commit()
        .map_err(|err| RepoError::Storage(format!("提交 http_acl_upsert 事务失败: {err}")))?;
    Ok(saved)
}

/// 删除规则：严格「先写 `http_acl_delete` 审计事件，再删除 `http_acl_rules` 行」，同事务原子提交。
pub fn delete_http_acl_rule(
    db: &SqlCipherDb,
    rule_id: &str,
    now_ms: i64,
) -> RepoResult<DeleteHttpAclRuleResponse> {
    if now_ms < 0 {
        return Err(RepoError::InvalidArgument(
            "now_ms 必须 >= 0".to_string(),
        ));
    }
    let rule_id = normalize_rule_id(rule_id)?;
    let conn = db.conn();
    let tx = conn
        .unchecked_transaction()
        .map_err(|err| RepoError::Storage(format!("开启 http_acl_delete 事务失败: {err}")))?;
    let existing = load_rule_by_id(&tx, &rule_id)?
        .ok_or_else(|| RepoError::NotFound(format!("HTTP ACL 规则不存在: {rule_id}")))?;
    let summary = json!({
        "rule_id": &existing.id,
        "client_id": &existing.client_id,
        "entity_id": &existing.entity_id,
        "allowed_methods": &existing.allowed_methods,
        "allowed_path_prefixes": &existing.allowed_path_prefixes,
        "approval_mode": &existing.approval_mode,
        "updated_at": now_ms,
    });
    let audit = append_audit_event(
        &tx,
        "http_acl_delete",
        AUDIT_ACTOR,
        Some(&existing.id),
        &summary,
        now_ms,
    )
    .map_err(|err| RepoError::Storage(format!("http_acl_delete 审计链写入失败: {}", err.message)))?;
    let deleted = tx
        .execute(
            "DELETE FROM http_acl_rules WHERE id = ?1;",
            params![rule_id.as_str()],
        )
        .map_err(|err| RepoError::Storage(format!("删除 http_acl_rules 失败: {err}")))?;
    if deleted != 1 {
        return Err(RepoError::Conflict(format!(
            "HTTP ACL 规则 {rule_id} 并发删除冲突"
        )));
    }
    tx.commit()
        .map_err(|err| RepoError::Storage(format!("提交 http_acl_delete 事务失败: {err}")))?;
    Ok(DeleteHttpAclRuleResponse {
        id: existing.id,
        deleted: true,
        audit_seq: audit.seq,
        audit_entry_hash: audit.entry_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TestDb {
        dir: PathBuf,
        db: SqlCipherDb,
    }

    impl TestDb {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-http-acl-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[5u8; 32]).unwrap();
            db.initialize().unwrap();
            Self { dir, db }
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn standing_with_write_methods_rejected_and_session_maps_to_approval_tier() {
        let t = TestDb::new("tier");
        let now = 1_790_000_000_000i64;

        // 含写方法的 http_acl 试图置为 standing 档位 -> 硬拒 STANDING_FORBIDDEN_FOR_MUTATION
        let err = upsert_http_acl_rule(
            &t.db,
            &UpsertHttpAclRuleRequest {
                id: None,
                client_id: "client-a".to_string(),
                entity_id: None,
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1".to_string()],
                approval_mode: Some("standing".to_string()),
            },
            now,
        )
        .unwrap_err();
        match err {
            RepoError::ValidationFailed(msg) => {
                assert!(
                    msg.contains(STANDING_FORBIDDEN_FOR_MUTATION),
                    "msg={msg}"
                );
            }
            other => panic!("expected ValidationFailed, got {other:?}"),
        }

        // 既有 e2e 回归契约：DB 枚举 `auto_readonly` + 含写方法仍允许落库，运行时以 ReadOnlyAuto 文案硬拒写方法
        let legacy = upsert_http_acl_rule(
            &t.db,
            &UpsertHttpAclRuleRequest {
                id: None,
                client_id: "client-legacy".to_string(),
                entity_id: None,
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1".to_string()],
                approval_mode: Some("auto_readonly".to_string()),
            },
            now + 3,
        )
        .unwrap();
        assert_eq!(legacy.approval_mode, "auto_readonly");
        assert_eq!(
            HttpApprovalMode::from_db_str(&legacy.approval_mode)
                .map(HttpApprovalMode::approval_tier),
            Some(ApprovalTier::Standing)
        );

        // session ↔ ApprovalTier::Session（兼容枚举 EachAll 已校准为有界会话租约档），落库原样回读 "session"
        let dto = upsert_http_acl_rule(
            &t.db,
            &UpsertHttpAclRuleRequest {
                id: None,
                client_id: "client-a".to_string(),
                entity_id: None,
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                allowed_path_prefixes: vec!["/v1/read".to_string()],
                approval_mode: Some("session".to_string()),
            },
            now + 1,
        )
        .unwrap();
        assert_eq!(dto.approval_mode, "session");
        // 兼容契约：DB "session" 仍落 HttpApprovalMode::EachAll，但正交审批档位校准为 Session（租约档）
        assert_eq!(
            HttpApprovalMode::from_db_str(&dto.approval_mode),
            Some(HttpApprovalMode::EachAll)
        );
        assert_eq!(
            HttpApprovalMode::from_db_str(&dto.approval_mode)
                .map(HttpApprovalMode::approval_tier),
            Some(ApprovalTier::Session)
        );

        // standing（auto_readonly）仅允许纯只读方法；落库 DB 枚举仍为 auto_readonly
        let ro = upsert_http_acl_rule(
            &t.db,
            &UpsertHttpAclRuleRequest {
                id: None,
                client_id: "client-ro".to_string(),
                entity_id: None,
                allowed_methods: vec!["GET".to_string(), "HEAD".to_string()],
                allowed_path_prefixes: vec!["/v1".to_string()],
                approval_mode: Some("standing".to_string()),
            },
            now + 2,
        )
        .unwrap();
        assert_eq!(ro.approval_mode, "auto_readonly");
        assert_eq!(
            HttpApprovalMode::from_db_str(&ro.approval_mode)
                .map(HttpApprovalMode::approval_tier),
            Some(ApprovalTier::Standing)
        );
    }
}
