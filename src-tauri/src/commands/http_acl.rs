//! Wave R6-3A · `http_acl_rules` 持久化三维 ACL IPC 命令层。
//!
//! 门控铁律：
//! * 三条命令均需解锁态（`with_session` 拦截 `CryptoLocked`）；
//! * 写操作（`upsert` / `delete`）额外受全防窥硬阻断 `PRIVACY_MASK_BLOCKED` 保护；
//! * 审计链写入与数据变更同事务（见 `repo::http_acl`），零明文凭据回显。

use tauri::State;

use crate::core::storage::sqlcipher::repo;
use crate::ipc::{
    DeleteHttpAclRuleRequest, DeleteHttpAclRuleResponse, HttpAclRuleDto, IpcError,
    ListHttpAclRulesQuery, UpsertHttpAclRuleRequest,
};
use crate::runtime::VaultRuntime;

fn now_ms() -> i64 {
    crate::core::storage::envelope::now_millis()
}

/// 运行时核心实现（Tauri command 与集成 E2E 复用，统一锁态/全防窥门控）。
pub fn upsert_http_acl_for_runtime(
    runtime: &VaultRuntime,
    request: &UpsertHttpAclRuleRequest,
    now_ms: i64,
) -> Result<HttpAclRuleDto, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止写入 HTTP ACL 规则",
        ));
    }
    super::v6::assert_sensitive_action_allowed(runtime, "http_acl_upsert")?;
    runtime.with_session(|session| Ok(repo::upsert_http_acl_rule(&session.db, request, now_ms)?))
}

/// 运行时核心实现：列出已持久化 HTTP ACL 规则（仅需解锁态）。
pub fn list_http_acl_for_runtime(
    runtime: &VaultRuntime,
    query: Option<&ListHttpAclRulesQuery>,
) -> Result<Vec<HttpAclRuleDto>, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止读取 HTTP ACL 规则",
        ));
    }
    runtime.with_session(|session| Ok(repo::list_http_acl_rules(&session.db, query)?))
}

/// 运行时核心实现：删除规则并先落盘 `http_acl_delete` 审计回执。
pub fn delete_http_acl_for_runtime(
    runtime: &VaultRuntime,
    request: &DeleteHttpAclRuleRequest,
    now_ms: i64,
) -> Result<DeleteHttpAclRuleResponse, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止删除 HTTP ACL 规则",
        ));
    }
    super::v6::assert_sensitive_action_allowed(runtime, "http_acl_delete")?;
    runtime.with_session(|session| Ok(repo::delete_http_acl_rule(&session.db, &request.id, now_ms)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_http_acl_upsert(
    state: State<'_, VaultRuntime>,
    request: UpsertHttpAclRuleRequest,
) -> Result<HttpAclRuleDto, IpcError> {
    upsert_http_acl_for_runtime(state.inner(), &request, now_ms())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_http_acl_list(
    state: State<'_, VaultRuntime>,
    query: Option<ListHttpAclRulesQuery>,
) -> Result<Vec<HttpAclRuleDto>, IpcError> {
    list_http_acl_for_runtime(state.inner(), query.as_ref())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_http_acl_delete(
    state: State<'_, VaultRuntime>,
    request: DeleteHttpAclRuleRequest,
) -> Result<DeleteHttpAclRuleResponse, IpcError> {
    delete_http_acl_for_runtime(state.inner(), &request, now_ms())
}
