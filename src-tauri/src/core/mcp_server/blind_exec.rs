//! Wave R4-2 · `av exec` 60s 一次性盲句柄状态机与受控子进程环境变量注入执行器。
//!
//! 安全钢线：
//! 1. 句柄形态为 `avh_<64hex>`（256-bit `getrandom` 随机熵），强绑定 `(client_id, entity_id, secret_kind, env_var_name, allowed_program, expires_at_ms)`；
//! 2. TTL 硬上限 `60s`（`MAX_BLIND_HANDLE_TTL_SECS = 60`），单次消费即原子移除（无论执行成功与否均不可重放），锁屏或停服瞬间全量清零销毁；
//! 3. 严禁通过 Shell 解释器（`cmd` / `powershell` / `pwsh` / `sh` / `bash` / `zsh` / `wsl` 等）间接拉起，直走 `std::process::Command::new(program).args(args)`；
//! 4. 真实密料仅以 `Zeroizing<String>` 瞬时注入子进程单一环境变量 `env_var_name`，子进程 `stdout`/`stderr` 在返回给调用方前强制经 `airlock::sanitize_outbound(..., active_mail_otps, &[secret.as_str()])` 清洗，确保哪怕子进程打印环境变量也只剩 `[REDACTED:SECRET]`。

use std::collections::HashMap;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::core::entities::{EntityType, SecretKind, SecretRef};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{BlindHandleReceiptDto, ExecBlindHandleResponse, IpcError, IpcErrorCode};
use crate::local_engine::airlock;

pub const MAX_BLIND_HANDLE_TTL_SECS: u64 = 60;
pub const MAX_BLIND_EXEC_TIMEOUT_SECS: u64 = 30;
pub const MAX_BLIND_EXEC_OUTPUT_BYTES: usize = 256 * 1024;

const FORBIDDEN_ENV_VARS: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "COMSPEC",
    "PATHEXT",
];

const FORBIDDEN_SHELL_BASENAMES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "wsl",
    "wsl.exe",
];

/// 仅允许白名单密料类型签发盲句柄（严禁 BackupCodes / Cvv / Pan / VerificationCode 等）。
pub fn validate_blind_secret_kind(kind: &SecretKind) -> Result<(), IpcError> {
    match kind {
        SecretKind::Password | SecretKind::ApiKey | SecretKind::OauthToken => Ok(()),
        _ => Err(IpcError::validation_failed(
            "该密料类型禁止通过 av exec 盲句柄注入（仅允许 password / api_key / oauth_token）",
        )),
    }
}

/// 校验目标环境变量名：仅允许 `[A-Z][A-Z0-9_]{1,63}` 且禁止系统关键变量。
pub fn validate_env_var_name(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 64 {
        return Err(IpcError::validation_failed(
            "env_var_name 长度须为 2..=64 且匹配 [A-Z][A-Z0-9_]{1,63}",
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(IpcError::validation_failed(
            "env_var_name 仅允许大写 ASCII 字母、数字与下划线且须以大写字母开头",
        ));
    }
    if FORBIDDEN_ENV_VARS.iter().any(|bad| *bad == trimmed) {
        return Err(IpcError::validation_failed(format!(
            "禁止注入系统关键环境变量: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

/// 剥离路径前缀并提取小写程序名，严格拦截常见 Shell 解释器，阻断参数注入。
pub fn validate_allowed_program(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(IpcError::validation_failed(
            "allowed_program 不能为空且长度不得超过 512",
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(IpcError::validation_failed(
            "allowed_program 包含非法控制字符",
        ));
    }
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    if basename.is_empty()
        || FORBIDDEN_SHELL_BASENAMES
            .iter()
            .any(|shell| *shell == basename)
    {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!("禁止通过 Shell 解释器执行盲句柄: {basename}"),
            detail: Some("MCP_BLIND_EXEC_SHELL_FORBIDDEN".to_string()),
        });
    }
    Ok(trimmed.to_string())
}

fn generate_blind_handle_token() -> Result<Zeroizing<String>, IpcError> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| IpcError::storage(format!("生成 256-bit 盲句柄随机熵失败: {e}")))?;
    let mut hex = String::with_capacity(4 + 64);
    hex.push_str("avh_");
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(Zeroizing::new(hex))
}

#[derive(Clone)]
pub struct BlindHandleRecord {
    pub client_id: String,
    pub entity_id: String,
    pub secret_kind: SecretKind,
    pub env_var_name: String,
    pub allowed_program: String,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for BlindHandleRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindHandleRecord")
            .field("client_id", &self.client_id)
            .field("entity_id", &self.entity_id)
            .field("secret_kind", &self.secret_kind)
            .field("env_var_name", &self.env_var_name)
            .field("allowed_program", &self.allowed_program)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

pub struct BlindHandleStore {
    handles: Mutex<HashMap<String, BlindHandleRecord>>,
}

impl BlindHandleStore {
    pub fn new() -> Self {
        Self {
            handles: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(
        &self,
        client_id: String,
        entity_id: String,
        secret_kind: SecretKind,
        env_var_name: String,
        allowed_program: String,
        ttl_secs: u64,
        now_ms: i64,
    ) -> Result<BlindHandleReceiptDto, IpcError> {
        validate_blind_secret_kind(&secret_kind)?;
        let env_var = validate_env_var_name(&env_var_name)?;
        let program = validate_allowed_program(&allowed_program)?;
        if ttl_secs == 0 || ttl_secs > MAX_BLIND_HANDLE_TTL_SECS {
            return Err(IpcError::validation_failed(format!(
                "盲句柄 TTL 须位于 1..={MAX_BLIND_HANDLE_TTL_SECS} 秒"
            )));
        }

        let token = generate_blind_handle_token()?;
        let expires_at_ms = now_ms.saturating_add((ttl_secs as i64).saturating_mul(1_000));
        let receipt = BlindHandleReceiptDto {
            handle_token: token.as_str().to_string(),
            client_id: client_id.clone(),
            entity_id: entity_id.clone(),
            secret_kind: secret_kind.clone(),
            env_var_name: env_var.clone(),
            allowed_program: program.clone(),
            expires_at_ms,
        };
        let record = BlindHandleRecord {
            client_id,
            entity_id,
            secret_kind,
            env_var_name: env_var,
            allowed_program: program,
            expires_at_ms,
        };

        let mut guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms >= now_ms);
        guard.insert(token.as_str().to_string(), record);
        Ok(receipt)
    }

    /// 原子校验并单次消费盲句柄：无论后续子进程是否成功，该句柄立即销毁不可重放。
    pub fn consume_matching(
        &self,
        handle_token: &str,
        client_id: &str,
        program: &str,
        now_ms: i64,
    ) -> Result<BlindHandleRecord, IpcError> {
        let token = handle_token.trim();
        let req_program = validate_allowed_program(program)?;
        if !token.starts_with("avh_") || token.len() != 68 {
            return Err(IpcError::validation_failed("盲句柄格式非法"));
        }

        let mut guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms >= now_ms);

        let Some(record) = guard.remove(token) else {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "盲句柄不存在、已消费或已超过 60s 有效期".to_string(),
                detail: Some("MCP_BLIND_HANDLE_INVALID_OR_EXPIRED".to_string()),
            });
        };

        if record.client_id != client_id.trim() {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "盲句柄归属客户端不匹配，已作废".to_string(),
                detail: Some("MCP_BLIND_HANDLE_CLIENT_MISMATCH".to_string()),
            });
        }
        if !program_matches(&record.allowed_program, &req_program) {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "执行程序与盲句柄绑定程序不匹配，已作废".to_string(),
                detail: Some("MCP_BLIND_HANDLE_PROGRAM_MISMATCH".to_string()),
            });
        }
        if record.expires_at_ms < now_ms {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "盲句柄已过期，已销毁".to_string(),
                detail: Some("MCP_BLIND_HANDLE_INVALID_OR_EXPIRED".to_string()),
            });
        }
        Ok(record)
    }

    pub fn clear_all(&self) {
        let mut guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (mut key, _) in guard.drain() {
            key.zeroize();
        }
    }

    pub fn active_count(&self, now_ms: i64) -> u32 {
        let mut guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms >= now_ms);
        guard.len() as u32
    }
}

fn program_matches(allowed: &str, requested: &str) -> bool {
    if cfg!(windows) {
        allowed.eq_ignore_ascii_case(requested)
    } else {
        allowed == requested
    }
}

/// 从实体的结构化属性中按 `SecretKind` 查找对应 `SecretRef` 并从 ColdStore 读取瞬时明文。
/// 严格拒绝邮件通道/邮件实体密料，避免绕过 `mail_messages` 零权限硬墙。
pub fn resolve_entity_secret_for_blind_exec(
    db: &SqlCipherDb,
    cold: &ColdStore,
    entity_id: &str,
    secret_kind: &SecretKind,
) -> Result<Zeroizing<String>, IpcError> {
    validate_blind_secret_kind(secret_kind)?;
    let detail = repo::get_entity(db, entity_id)?;
    if detail.entity.entity_type == EntityType::Email {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "禁止对邮箱实体执行 MCP 盲句柄密料注入".to_string(),
            detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
        });
    }

    let attr_val = serde_json::to_value(&detail.entity.attributes)
        .map_err(|e| IpcError::storage(format!("序列化实体属性查找 SecretRef 失败: {e}")))?;

    let mut found_blob_id: Option<String> = None;
    find_matching_secret_ref(&attr_val, secret_kind, &mut found_blob_id);

    let Some(blob_id) = found_blob_id else {
        return Err(IpcError::not_found(format!(
            "实体 {entity_id} 未找到类型为 {secret_kind:?} 的密料引用"
        )));
    };

    let raw_bytes = Zeroizing::new(cold.get(&blob_id).map_err(IpcError::storage)?);
    let secret_str = String::from_utf8(raw_bytes.to_vec())
        .map_err(|_| IpcError::validation_failed("目标密料非合法 UTF-8 文本，禁止注入环境变量"))?;
    Ok(Zeroizing::new(secret_str))
}

fn find_matching_secret_ref(
    node: &serde_json::Value,
    target_kind: &SecretKind,
    out: &mut Option<String>,
) {
    if out.is_some() {
        return;
    }
    match node {
        serde_json::Value::Object(map) => {
            if map.contains_key("kind") && map.contains_key("cold_blob_id") {
                if let Ok(secret_ref) = serde_json::from_value::<SecretRef>(node.clone()) {
                    if &secret_ref.kind == target_kind {
                        *out = Some(secret_ref.cold_blob_id);
                        return;
                    }
                }
            }
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if lower.contains("mail_") || lower.contains("verification_code") {
                    continue;
                }
                find_matching_secret_ref(v, target_kind, out);
                if out.is_some() {
                    return;
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                find_matching_secret_ref(item, target_kind, out);
                if out.is_some() {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn read_bounded_stream<R: Read + Send + 'static>(
    mut stream: R,
    limit: usize,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut total = 0usize;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(limit.saturating_sub(total));
                    if take > 0 {
                        buf.extend_from_slice(&chunk[..take]);
                        total += take;
                    }
                    if total >= limit {
                        // 继续排空避免子进程写管道阻塞，但不再追加至内存。
                        continue;
                    }
                }
                Err(_) => break,
            }
        }
        buf
    })
}

/// Wave R4-9 · 活跃受控子进程注册表（供锁屏 / 停服 / 吊销一键强杀）。
static ACTIVE_BLIND_CHILDREN: OnceLock<Mutex<HashMap<u32, Arc<Mutex<Option<Child>>>>>> =
    OnceLock::new();

fn active_children_registry() -> &'static Mutex<HashMap<u32, Arc<Mutex<Option<Child>>>>> {
    ACTIVE_BLIND_CHILDREN.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 强杀全部正在运行中的盲句柄受控子进程（锁屏 / 停服 / 一键吊销联动调用）。
pub fn kill_all_active_children() -> u32 {
    let entries: Vec<Arc<Mutex<Option<Child>>>> = {
        let mut guard = active_children_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.drain().map(|(_, handle)| handle).collect()
    };
    let mut killed = 0u32;
    for handle in entries {
        let mut child_guard = handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ref mut child) = *child_guard {
            let _ = child.kill();
            let _ = child.wait();
            killed = killed.saturating_add(1);
        }
        *child_guard = None;
    }
    killed
}

#[allow(dead_code)]
pub fn active_children_count() -> u32 {
    active_children_registry()
        .lock()
        .map(|g| g.len() as u32)
        .unwrap_or(0)
}

fn base64_encode_bytes(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL_TABLE } else { STD_TABLE };
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3F) as usize] as char);
        out.push(table[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((triple >> 6) & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(triple & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn url_encode_bytes(input: &[u8], uppercase: bool, encode_all_non_alnum: bool) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        let keep = if encode_all_non_alnum {
            b.is_ascii_alphanumeric()
        } else {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
        };
        if keep {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            if uppercase {
                let _ = write!(&mut out, "%{b:02X}");
            } else {
                let _ = write!(&mut out, "%{b:02x}");
            }
        }
    }
    out
}

fn hex_encode_bytes(input: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        use std::fmt::Write as _;
        if uppercase {
            let _ = write!(&mut out, "{b:02X}");
        } else {
            let _ = write!(&mut out, "{b:02x}");
        }
    }
    out
}

/// Wave R4-9 · 4 编码反回显清洗（原文 / 标准+URL Base64 / 百分号 URL 编码 / 大小写 Hex -> `[REDACTED]`）。
pub fn scrub_secret_four_encodings(input: &str, secrets: &[&str]) -> (String, u32) {
    if input.is_empty() || secrets.is_empty() {
        return (input.to_string(), 0);
    }
    let mut text = input.to_string();
    let mut total_replaced = 0u32;

    for raw in secrets {
        let trimmed = raw.trim();
        if trimmed.len() < 3 {
            continue;
        }
        let bytes = trimmed.as_bytes();
        let mut variants = Vec::with_capacity(9);
        variants.push(trimmed.to_string());
        variants.push(base64_encode_bytes(bytes, false, true));
        variants.push(base64_encode_bytes(bytes, false, false));
        variants.push(base64_encode_bytes(bytes, true, true));
        variants.push(base64_encode_bytes(bytes, true, false));
        variants.push(url_encode_bytes(bytes, true, false));
        variants.push(url_encode_bytes(bytes, false, false));
        variants.push(url_encode_bytes(bytes, true, true));
        variants.push(url_encode_bytes(bytes, false, true));
        variants.push(hex_encode_bytes(bytes, false));
        variants.push(hex_encode_bytes(bytes, true));

        // 长串优先替换，避免短前缀残留导致局部未脱敏。
        variants.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        variants.dedup();

        for needle in variants {
            if needle.len() < 3 {
                continue;
            }
            if text.contains(&needle) {
                let hits = text.matches(&needle).count() as u32;
                text = text.replace(&needle, "[REDACTED]");
                total_replaced = total_replaced.saturating_add(hits);
            }
        }
    }

    (text, total_replaced)
}

#[cfg(windows)]
const CLEANROOM_ENV_WHITELIST: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "PATHEXT",
    "WINDIR",
];

#[cfg(not(windows))]
const CLEANROOM_ENV_WHITELIST: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM"];

/// 子进程环境变量净室：先 `env_clear()` 清除宿主全部环境变量，仅回填 OS 最小运行白名单。
fn apply_cleanroom_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in CLEANROOM_ENV_WHITELIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

/// 直拉受控子进程并瞬时注入单一环境变量，退出后对 stdout/stderr 强制执行 4 编码反回显 + airlock 抹除。
pub fn execute_blind_command(
    program: &str,
    args: &[String],
    env_var_name: &str,
    secret: &Zeroizing<String>,
    active_mail_otps: &[Zeroizing<String>],
    timeout_secs: u64,
    now_ms: i64,
) -> Result<ExecBlindHandleResponse, IpcError> {
    let clean_program = validate_allowed_program(program)?;
    let clean_env = validate_env_var_name(env_var_name)?;
    let capped_timeout = timeout_secs.clamp(1, MAX_BLIND_EXEC_TIMEOUT_SECS);

    let mut cmd = Command::new(&clean_program);
    cmd.args(args);
    apply_cleanroom_env(&mut cmd);
    cmd.env(&clean_env, secret.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| IpcError::storage(format!("启动受控子进程失败: {e}")))?;

    let pid = child.id();
    let stdout_handle = child
        .stdout
        .take()
        .map(|s| read_bounded_stream(s, MAX_BLIND_EXEC_OUTPUT_BYTES));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| read_bounded_stream(s, MAX_BLIND_EXEC_OUTPUT_BYTES));

    let child_arc = Arc::new(Mutex::new(Some(child)));
    {
        let mut reg = active_children_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.insert(pid, Arc::clone(&child_arc));
    }

    let deadline = Instant::now() + Duration::from_secs(capped_timeout);
    let mut timed_out = false;
    let exit_code = loop {
        let poll_res = {
            let mut guard = child_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_mut() {
                Some(c) => match c.try_wait() {
                    Ok(Some(status)) => {
                        *guard = None;
                        Some(status.code().unwrap_or(-1))
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            timed_out = true;
                            let _ = c.kill();
                            let _ = c.wait();
                            *guard = None;
                            Some(-1)
                        } else {
                            None
                        }
                    }
                    Err(_) => {
                        let _ = c.kill();
                        let _ = c.wait();
                        *guard = None;
                        Some(-1)
                    }
                },
                None => Some(-1), // 已被锁屏/停服强杀
            }
        };
        if let Some(code) = poll_res {
            break code;
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    {
        let mut reg = active_children_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.remove(&pid);
    }

    let raw_stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    let raw_stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();

    let context_secrets = [secret.as_str()];
    let out_air = airlock::sanitize_outbound(&raw_stdout, active_mail_otps, &context_secrets);
    let err_air = airlock::sanitize_outbound(&raw_stderr, active_mail_otps, &context_secrets);
    let (out_four, out_enc_cnt) =
        scrub_secret_four_encodings(&out_air.sanitized_text, &context_secrets);
    let (err_four, err_enc_cnt) =
        scrub_secret_four_encodings(&err_air.sanitized_text, &context_secrets);

    Ok(ExecBlindHandleResponse {
        exit_code,
        stdout: out_four,
        stderr: err_four,
        redacted_count: out_enc_cnt
            .saturating_add(err_enc_cnt)
            .saturating_add(out_air.redacted_count)
            .saturating_add(err_air.redacted_count),
        timed_out,
        executed_at_ms: now_ms,
    })
}

#[cfg(test)]
mod cleanroom_tests {
    use super::*;

    #[test]
    fn execute_blind_command_clears_host_env_and_scrubs_injected_secret() {
        const SENTINEL_KEY: &str = "AV_HOST_LEAK_SENTINEL";
        const SENTINEL_VAL: &str = "host_secret_value_r414";
        const INJECTED_KEY: &str = "AV_TEST_BLIND_SECRET";
        const INJECTED_VAL: &str = "sk-blind-cleanroom-9876543210";

        std::env::set_var(SENTINEL_KEY, SENTINEL_VAL);

        let script = format!(
            "const s = process.env.{SENTINEL_KEY} || ''; \
             const k = process.env.{INJECTED_KEY} || ''; \
             console.log('SENTINEL=' + s + '|HAS_INJECTED=' + (k.length > 0) + '|ECHO=' + k);"
        );
        let secret = Zeroizing::new(INJECTED_VAL.to_string());
        let res = execute_blind_command(
            "node",
            &["-e".to_string(), script],
            INJECTED_KEY,
            &secret,
            &[],
            10,
            1_700_000_000_000,
        );

        std::env::remove_var(SENTINEL_KEY);

        let out = res.expect("node blind exec should succeed");
        assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
        assert!(!out.timed_out);
        assert!(
            out.stdout.contains("SENTINEL=|HAS_INJECTED=true|"),
            "host sentinel leaked or injected secret missing: {}",
            out.stdout
        );
        assert!(
            !out.stdout.contains(SENTINEL_VAL),
            "host sentinel value must never appear in child stdout"
        );
        assert!(
            !out.stdout.contains(INJECTED_VAL),
            "injected secret must be scrubbed from stdout"
        );
        assert!(
            out.redacted_count >= 1,
            "expected at least 1 redaction for echoed secret, got {}",
            out.redacted_count
        );
    }
}
