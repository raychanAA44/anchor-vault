//! Wave R4-2 · 外向 MCP Server 宿主状态机、客户端白名单、挂起授权队列与锁屏联动。
//!
//! 安全边界：
//! - 默认关闭（`enabled = false`），零 TCP/UDP/HTTP/SSE 端口监听，仅支持本地 `stdio` / 进程内受控调用；
//! - 显式客户端白名单使用 256-bit 随机握手令牌 + 常量时间比较，DTO 永不回显明文令牌，仅暴露 SHA-256 指纹前缀；
//! - `stop_global_mcp_server()` 由 `VaultRuntime::lock()` 在释放 `self.state.lock()` 之后调用，瞬间停服、清空全部挂起授权与活跃 60s 盲句柄。

pub mod blind_exec;
pub mod protocol;
pub mod transport;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::entities::SecretKind;
use crate::ipc::{
    IpcError, IpcErrorCode, McpAuditEntryDto, McpClientProfile, McpClientWhitelistItemDto,
    McpHostStatusDto, McpPendingAuthDto, ResolveMcpAuthResponse,
};

const MAX_AUDIT_ENTRIES: usize = 64;
const MAX_PENDING_AUTH_QUEUE: usize = 32;
const DEFAULT_PENDING_AUTH_TTL_MS: i64 = 60_000;

struct WhitelistedClient {
    client_id: String,
    client_name: String,
    token: Zeroizing<String>,
    token_fingerprint: String,
    added_at_ms: i64,
    profile: McpClientProfile,
}

struct TrackedClientHandle {
    handle_token: Zeroizing<String>,
    allowed_program: String,
    expires_at_ms: i64,
}

pub type AuthRequestedHook = Arc<dyn Fn(&McpPendingAuthDto) + Send + Sync>;

pub struct McpHostManager {
    enabled: AtomicBool,
    whitelist: Mutex<HashMap<String, WhitelistedClient>>,
    pending_auth: Mutex<HashMap<String, McpPendingAuthDto>>,
    blind_handles: blind_exec::BlindHandleStore,
    client_active_handles: Mutex<HashMap<String, Vec<TrackedClientHandle>>>,
    audit_log: Mutex<VecDeque<McpAuditEntryDto>>,
    auth_requested_hook: Mutex<Option<AuthRequestedHook>>,
}

impl McpHostManager {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            whitelist: Mutex::new(HashMap::new()),
            pending_auth: Mutex::new(HashMap::new()),
            blind_handles: blind_exec::BlindHandleStore::new(),
            client_active_handles: Mutex::new(HashMap::new()),
            audit_log: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES)),
            auth_requested_hook: Mutex::new(None),
        }
    }

    pub fn set_auth_requested_hook(&self, hook: Option<AuthRequestedHook>) {
        let mut guard = self
            .auth_requested_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = hook;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn set_enabled(&self, enabled: bool, now_ms: i64) {
        if enabled {
            self.enabled.store(true, Ordering::SeqCst);
            self.record_audit(now_ms, "desktop", "host_enabled", "ok", "MCP 本地宿主已启用");
        } else {
            self.stop(now_ms);
        }
    }

    pub fn stop(&self, now_ms: i64) {
        self.enabled.store(false, Ordering::SeqCst);
        {
            let mut pending = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.clear();
        }
        {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracked.clear();
        }
        self.blind_handles.clear_all();
        self.record_audit(
            now_ms,
            "system",
            "host_stopped",
            "ok",
            "MCP 宿主已停止并清空全部挂起授权与活跃盲句柄",
        );
    }

    pub fn record_audit(
        &self,
        timestamp_ms: i64,
        client_id: &str,
        action: &str,
        outcome: &str,
        detail: &str,
    ) {
        let mut guard = self
            .audit_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_AUDIT_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(McpAuditEntryDto {
            timestamp_ms,
            client_id: client_id.to_string(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail: detail.to_string(),
        });
    }

    /// 注册或轮换信任客户端（兼容旧 3 参数调用，默认赋予 `DevBlindExec`；IPC 入口须走 `add_whitelisted_client_with_profile`）。
    #[allow(dead_code)]
    pub fn add_whitelisted_client(
        &self,
        client_id: &str,
        client_name: &str,
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        self.add_whitelisted_client_with_profile(
            client_id,
            client_name,
            McpClientProfile::DevBlindExec,
            now_ms,
        )
    }

    /// Wave R4-7 · 按显式最小权限 Profile 注册或轮换信任客户端，返回一次性明文握手令牌（后续列表仅暴露指纹，绝不回显明文）。
    pub fn add_whitelisted_client_with_profile(
        &self,
        client_id: &str,
        client_name: &str,
        profile: McpClientProfile,
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        let id = client_id.trim();
        let name = client_name.trim();
        if id.is_empty() || id.len() > 64 {
            return Err(IpcError::invalid_argument("client_id 长度须为 1..=64"));
        }
        if name.is_empty() || name.len() > 96 {
            return Err(IpcError::invalid_argument("client_name 长度须为 1..=96"));
        }
        let token = generate_prefixed_token("avm_")?;
        let fingerprint = compute_token_fingerprint(token.as_str());
        let dto = McpClientWhitelistItemDto {
            client_id: id.to_string(),
            client_name: name.to_string(),
            token_fingerprint: fingerprint.clone(),
            added_at_ms: now_ms,
            profile,
        };
        let entry = WhitelistedClient {
            client_id: id.to_string(),
            client_name: name.to_string(),
            token: token.clone(),
            token_fingerprint: fingerprint,
            added_at_ms: now_ms,
            profile,
        };
        {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(id.to_string(), entry);
        }
        self.record_audit(
            now_ms,
            id,
            "whitelist_add",
            "ok",
            &format!("已登记信任 MCP 客户端 (profile={})", profile_slug(profile)),
        );
        Ok((dto, token))
    }

    /// Wave R4-7 · 移除信任客户端并同步吊销其全部挂起授权（`pending_auth`）与活跃 `60s` 盲句柄（`blind_handles`）。
    pub fn remove_whitelisted_client(&self, client_id: &str, now_ms: i64) -> Result<(), IpcError> {
        let id = client_id.trim();
        if id.is_empty() {
            return Err(IpcError::invalid_argument("client_id 不能为空"));
        }
        let removed = {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(id).is_some()
        };
        if !removed {
            return Err(IpcError::not_found(format!("未找到已登记客户端: {id}")));
        }

        let revoked_pending = {
            let mut pending = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = pending.len();
            pending.retain(|_, v| v.client_id != id);
            before.saturating_sub(pending.len())
        };

        let tracked_for_client = {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracked.remove(id).unwrap_or_default()
        };
        let mut revoked_handles = 0usize;
        for h in tracked_for_client {
            if self
                .blind_handles
                .consume_matching(h.handle_token.as_str(), id, &h.allowed_program, now_ms)
                .is_ok()
            {
                revoked_handles = revoked_handles.saturating_add(1);
            }
        }

        self.record_audit(
            now_ms,
            id,
            "whitelist_remove",
            "ok",
            &format!(
                "已移除信任 MCP 客户端并同步吊销 pending_auth={revoked_pending}, blind_handles={revoked_handles}"
            ),
        );
        Ok(())
    }

    pub fn list_whitelisted_clients(&self) -> Vec<McpClientWhitelistItemDto> {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut items: Vec<McpClientWhitelistItemDto> = guard
            .values()
            .map(|c| McpClientWhitelistItemDto {
                client_id: c.client_id.clone(),
                client_name: c.client_name.clone(),
                token_fingerprint: c.token_fingerprint.clone(),
                added_at_ms: c.added_at_ms,
                profile: c.profile,
            })
            .collect();
        items.sort_by(|a, b| a.added_at_ms.cmp(&b.added_at_ms).then(a.client_id.cmp(&b.client_id)));
        items
    }

    /// 查询已登记客户端当前生效的 Profile（若已被吊销则返回 `None`）。
    pub fn client_profile(&self, client_id: &str) -> Option<McpClientProfile> {
        let id = client_id.trim();
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(id).map(|entry| entry.profile)
    }

    /// 常量时间校验客户端白名单与握手令牌，返回 `(client_name, profile)`。
    pub fn authenticate_client(
        &self,
        client_id: &str,
        handshake_token: &str,
        now_ms: i64,
    ) -> Result<(String, McpClientProfile), IpcError> {
        let id = client_id.trim();
        let token = handshake_token.trim();
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = guard.get(id) {
            if constant_time_eq(entry.token.as_bytes(), token.as_bytes()) {
                let name = entry.client_name.clone();
                let profile = entry.profile;
                drop(guard);
                self.record_audit(
                    now_ms,
                    id,
                    "handshake",
                    "ok",
                    &format!("客户端握手校验通过 (profile={})", profile_slug(profile)),
                );
                return Ok((name, profile));
            }
        }
        drop(guard);
        self.record_audit(
            now_ms,
            if id.is_empty() { "<empty>" } else { id },
            "handshake",
            "rejected",
            "MCP_CLIENT_NOT_WHITELISTED",
        );
        Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "客户端不在显式白名单内或握手令牌无效".to_string(),
            detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
        })
    }

    pub fn enqueue_pending_auth(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        now_ms: i64,
    ) -> Result<McpPendingAuthDto, IpcError> {
        blind_exec::validate_blind_secret_kind(&secret_kind)?;
        let clean_env = blind_exec::validate_env_var_name(env_var_name)?;
        let clean_program = blind_exec::validate_allowed_program(allowed_program)?;

        let req_id = generate_prefixed_token("mcpreq_")?;
        let dto = McpPendingAuthDto {
            request_id: req_id.as_str().to_string(),
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            entity_id: entity_id.to_string(),
            target_entity_label: target_entity_label.to_string(),
            secret_kind,
            env_var_name: clean_env,
            allowed_program: clean_program,
            action_summary: action_summary.to_string(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(DEFAULT_PENDING_AUTH_TTL_MS),
        };
        {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, v| v.expires_at_ms >= now_ms);
            if guard.len() >= MAX_PENDING_AUTH_QUEUE {
                return Err(IpcError::conflict("待授权队列已满，请先处理桌面端挂起请求"));
            }
            guard.insert(dto.request_id.clone(), dto.clone());
        }
        self.record_audit(
            now_ms,
            client_id,
            "request_blind_handle",
            "pending",
            "已入队等待桌面端人工批准",
        );
        let hook = self
            .auth_requested_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(cb) = hook {
            cb(&dto);
        }
        Ok(dto)
    }

    pub fn list_pending_auth(&self, now_ms: i64) -> Vec<McpPendingAuthDto> {
        let mut guard = self
            .pending_auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms >= now_ms);
        let mut items: Vec<McpPendingAuthDto> = guard.values().cloned().collect();
        items.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms));
        items
    }

    pub fn resolve_pending_auth(
        &self,
        request_id: &str,
        approve: bool,
        ttl_secs: Option<u64>,
        now_ms: i64,
    ) -> Result<ResolveMcpAuthResponse, IpcError> {
        let req_id = request_id.trim();
        let pending = {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, v| v.expires_at_ms >= now_ms);
            guard.remove(req_id)
        };
        let Some(item) = pending else {
            return Err(IpcError::not_found("待授权请求不存在或已过期"));
        };
        if !approve {
            self.record_audit(
                now_ms,
                &item.client_id,
                "resolve_auth",
                "rejected",
                "桌面端用户已拒绝盲句柄授权请求",
            );
            return Ok(ResolveMcpAuthResponse {
                request_id: item.request_id,
                approved: false,
                blind_handle: None,
            });
        }

        let ttl = ttl_secs.unwrap_or(blind_exec::MAX_BLIND_HANDLE_TTL_SECS);
        let receipt = self.blind_handles.issue(
            item.client_id.clone(),
            item.entity_id,
            item.secret_kind,
            item.env_var_name,
            item.allowed_program,
            ttl,
            now_ms,
        )?;
        {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = tracked.entry(item.client_id.clone()).or_default();
            entry.retain(|h| h.expires_at_ms >= now_ms);
            entry.push(TrackedClientHandle {
                handle_token: Zeroizing::new(receipt.handle_token.clone()),
                allowed_program: receipt.allowed_program.clone(),
                expires_at_ms: receipt.expires_at_ms,
            });
        }
        self.record_audit(
            now_ms,
            &item.client_id,
            "resolve_auth",
            "approved",
            "桌面端用户已批准并签发 60s 一次性盲句柄",
        );
        Ok(ResolveMcpAuthResponse {
            request_id: item.request_id,
            approved: true,
            blind_handle: Some(receipt),
        })
    }

    pub fn consume_blind_handle(
        &self,
        handle_token: &str,
        client_id: &str,
        program: &str,
        now_ms: i64,
    ) -> Result<blind_exec::BlindHandleRecord, IpcError> {
        let res = self
            .blind_handles
            .consume_matching(handle_token, client_id, program, now_ms);
        {
            let trimmed_token = handle_token.trim();
            let trimmed_client = client_id.trim();
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(list) = tracked.get_mut(trimmed_client) {
                list.retain(|h| h.handle_token.as_str() != trimmed_token && h.expires_at_ms >= now_ms);
                if list.is_empty() {
                    tracked.remove(trimmed_client);
                }
            }
        }
        match &res {
            Ok(_) => self.record_audit(
                now_ms,
                client_id,
                "exec_blind_handle",
                "consumed",
                "一次性盲句柄已消费并进入受控子进程注入",
            ),
            Err(err) => self.record_audit(
                now_ms,
                client_id,
                "exec_blind_handle",
                "rejected",
                err.detail.as_deref().unwrap_or(&err.message),
            ),
        }
        res
    }

    /// Wave R4-7 · 哈希级不可逆审计：记录盲句柄取用密料的 SHA-256 前 12 位指纹（`cred_sha256=<12hex>`），严禁记录明文片段。
    pub fn record_blind_handle_execution_audit(
        &self,
        now_ms: i64,
        client_id: &str,
        outcome: &str,
        cred_sha256_12: &str,
        program: &str,
        exit_code: Option<i32>,
    ) {
        let detail = match exit_code {
            Some(code) => format!(
                "盲句柄子进程执行完成 (program={program}, exit_code={code}, cred_sha256={cred_sha256_12})"
            ),
            None => format!(
                "盲句柄子进程执行失败 (program={program}, cred_sha256={cred_sha256_12})"
            ),
        };
        self.record_audit(now_ms, client_id, "exec_blind_handle", outcome, &detail);
    }

    pub fn status(&self, vault_locked: bool, now_ms: i64) -> McpHostStatusDto {
        let whitelisted_clients_count = self
            .whitelist
            .lock()
            .map(|g| g.len() as u32)
            .unwrap_or(0);
        let pending_auth_count = self.list_pending_auth(now_ms).len() as u32;
        let active_blind_handles_count = self.blind_handles.active_count(now_ms);
        let recent_audit = self
            .audit_log
            .lock()
            .map(|g| g.iter().rev().take(20).cloned().collect())
            .unwrap_or_default();
        McpHostStatusDto {
            enabled: self.is_enabled(),
            transport: "stdio".to_string(),
            vault_locked,
            whitelisted_clients_count,
            pending_auth_count,
            active_blind_handles_count,
            recent_audit,
        }
    }
}

fn generate_prefixed_token(prefix: &str) -> Result<Zeroizing<String>, IpcError> {
    let mut entropy = [0u8; 24];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| IpcError::storage(format!("生成随机令牌失败: {e}")))?;
    let mut out = String::with_capacity(prefix.len() + 48);
    out.push_str(prefix);
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(Zeroizing::new(out))
}

fn profile_slug(profile: McpClientProfile) -> &'static str {
    match profile {
        McpClientProfile::ReadonlyAudit => "readonly_audit",
        McpClientProfile::DevBlindExec => "dev_blind_exec",
    }
}

/// Wave R4-7 · 计算取用密料的 SHA-256 前 12 位不可逆指纹（`12hex`），严禁暴露任何明文。
pub fn compute_credential_sha256_12(secret: &str) -> String {
    compute_token_fingerprint(secret)
}

fn compute_token_fingerprint(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

static GLOBAL_MCP_HOST: OnceLock<McpHostManager> = OnceLock::new();

pub fn global_mcp_host_manager() -> &'static McpHostManager {
    GLOBAL_MCP_HOST.get_or_init(McpHostManager::new)
}

/// 锁屏 / 退出时强制停止外向 MCP Server 宿主与本地传输监听，清空全部挂起授权与活跃 60s 盲句柄。
pub fn stop_global_mcp_server() {
    if let Some(mgr) = GLOBAL_MCP_HOST.get() {
        mgr.stop(crate::mail::parser::now_millis());
    }
    transport::stop_global_mcp_transport();
}
