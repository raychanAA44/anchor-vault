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

use sha2::{Digest, Sha256};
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

pub const FORBIDDEN_SHELL_BASENAMES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "zsh.exe",
    "dash",
    "dash.exe",
    "fish",
    "fish.exe",
    "ksh",
    "ksh.exe",
    "csh",
    "csh.exe",
    "tcsh",
    "tcsh.exe",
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

/// WO-P0-03 · `SecretKind` → `av://` 指针字段名（与 `parse_av_pointer` 白名单一致）。
pub fn secret_kind_pointer_field(kind: &SecretKind) -> &'static str {
    match kind {
        SecretKind::ApiKey => "api_key",
        SecretKind::Password => "password",
        SecretKind::OauthToken => "oauth_token",
        _ => "secret",
    }
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// WO-P0-03 · 规范化 `argv` 全参数数组（含经 `validate_allowed_program` 校验的程序名）→ 稳定 JSON 数组。
pub fn canonical_argv_json(program: &str, args: &[String]) -> Result<String, IpcError> {
    let clean_program = validate_allowed_program(program)?;
    if args.len() > 128 {
        return Err(IpcError::invalid_argument("argv 参数数量不得超过 128"));
    }
    let mut argv: Vec<String> = Vec::with_capacity(args.len() + 1);
    argv.push(clean_program);
    for arg in args {
        if arg.len() > 4096 {
            return Err(IpcError::invalid_argument("单个 argv 参数长度不得超过 4096"));
        }
        argv.push(arg.clone());
    }
    serde_json::to_string(&argv)
        .map_err(|e| IpcError::storage(format!("序列化规范化 argv 失败: {e}")))
}

/// WO-P0-03 · 规范化 `argv` 全参数数组的 SHA-256 十六进制摘要（任一参数/标志位变化即不同）。
pub fn argv_sha256_hex(program: &str, args: &[String]) -> Result<String, IpcError> {
    Ok(sha256_hex_bytes(canonical_argv_json(program, args)?.as_bytes()))
}

/// 从已拆分 `argv` 数组（`argv[0]` = program）计算同一 SHA-256 摘要（桥接 `--inject-env` 与服务端同源）。
pub fn argv_sha256_from_array(argv: &[String]) -> Result<String, IpcError> {
    let program = argv
        .first()
        .ok_or_else(|| IpcError::invalid_argument("argv 不能为空"))?;
    argv_sha256_hex(program, &argv[1..])
}

/// 规范化绑定指针集合（如 `ENV=av://ent/password`）：trim、去空、字典序排序、去重。
pub fn normalize_binding_pointers(bindings: &[String]) -> Vec<String> {
    let mut out: Vec<String> = bindings
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// WO-P0-03 · 会话审批租约最终指纹：绑定 `argv` SHA-256 + 规范化绑定指针集合。
/// 任一参数、标志位或绑定指针（`av://` 目标）变更即视为未命中租约，回退人工确认。
pub fn session_binding_sha256(
    argv_sha256: &str,
    binding_pointers: &[String],
) -> Result<String, IpcError> {
    let argv_hash = argv_sha256.trim().to_ascii_lowercase();
    if argv_hash.len() != 64 || !argv_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IpcError::invalid_argument(
            "argv_sha256 必须为 64 位十六进制 SHA-256",
        ));
    }
    let normalized = normalize_binding_pointers(binding_pointers);
    let bindings_json = serde_json::to_string(&normalized)
        .map_err(|e| IpcError::storage(format!("序列化绑定指针集合失败: {e}")))?;
    let payload = format!("argv_sha256={argv_hash}\nbindings={bindings_json}");
    Ok(sha256_hex_bytes(payload.as_bytes()))
}

/// `exec.cli` / `--inject-env` 统一会话租约指纹：`argv` 全参数数组 + 绑定指针集合。
pub fn cli_session_binding_sha256(
    program: &str,
    args: &[String],
    binding_pointers: &[String],
) -> Result<String, IpcError> {
    let argv_hash = argv_sha256_hex(program, args)?;
    session_binding_sha256(&argv_hash, binding_pointers)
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

/// Wave R4-15 · Windows Job Object 零依赖 FFI 封装（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），
/// 进程退出、锁屏强杀或主进程异常崩溃时由 OS 内核级联回收整棵受控子进程树。
#[cfg(windows)]
pub struct JobHandle {
    handle: *mut std::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for JobHandle {}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr;

    use super::JobHandle;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(
            attributes: *const SecurityAttributes,
            name: *const u16,
        ) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    impl JobHandle {
        pub fn new_kill_on_close() -> Result<Self, String> {
            // SAFETY: 传入空安全属性与空名称创建匿名 Job Object。
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let job = Self { handle };
            let mut info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` 满足 Win32 `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` 布局与字节大小。
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(job)
        }

        pub fn assign_child(&self, child: &Child) -> Result<(), String> {
            let proc_handle = child.as_raw_handle();
            // SAFETY: `self.handle` 为有效 Job 句柄，`proc_handle` 为存活子进程句柄。
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for JobHandle {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: 仅在有效句柄上释放一次，触发内核 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`。
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }
}

#[cfg(unix)]
pub struct JobHandle {
    pgid: std::sync::atomic::AtomicI32,
}

#[cfg(unix)]
impl JobHandle {
    pub fn new_kill_on_close() -> Result<Self, String> {
        Ok(Self {
            pgid: std::sync::atomic::AtomicI32::new(0),
        })
    }

    /// 记录受控子进程的进程组 ID；调用方须在 spawn 前经
    /// `configure_isolated_process_group` 设置 `CommandExt::process_group(0)`
    /// （等价于子进程 `pre_exec` 中执行 `setpgid(0, 0)`），使子进程 PID 即其独立进程组 PGID。
    pub fn assign_child(&self, child: &Child) -> Result<(), String> {
        let pid = i32::try_from(child.id())
            .map_err(|_| "子进程 PID 超出 i32 范围，无法记录进程组".to_string())?;
        if pid <= 0 {
            return Err("子进程 PID 非法，无法记录进程组".to_string());
        }
        self.pgid
            .store(pid, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Unix 下按进程组级联强杀整棵子进程树（`kill(-pgid, SIGKILL)`）。
/// Windows 行为完全独立（由 Job Object 内核级联回收）。
#[cfg(unix)]
fn terminate_unix_process_group(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    // SAFETY: 负 PID 通知内核向整个独立进程组发送 SIGKILL；失败返回非零但不阻塞释放路径。
    unsafe {
        let _ = kill(-pgid, SIGKILL);
    }
}

#[cfg(unix)]
impl Drop for JobHandle {
    fn drop(&mut self) {
        let pgid = *self.pgid.get_mut();
        terminate_unix_process_group(pgid);
    }
}

#[cfg(not(any(windows, unix)))]
pub struct JobHandle;

#[cfg(not(any(windows, unix)))]
impl JobHandle {
    pub fn new_kill_on_close() -> Result<Self, String> {
        Ok(Self)
    }

    pub fn assign_child(&self, _child: &Child) -> Result<(), String> {
        Ok(())
    }
}

/// Unix 下为受控子进程配置独立进程组：`CommandExt::process_group(0)` 在子进程
/// `pre_exec` 阶段执行 `setpgid(0, 0)`，使子进程成为新进程组组长，
/// 确保 `JobHandle::drop` 能以 `terminate_unix_process_group`（`kill(-pgid, SIGKILL)`）级联强杀；
/// Windows 由 Job Object 内核级联回收，无需额外配置（Windows 路径零改动）。
#[cfg(unix)]
pub fn configure_isolated_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(not(unix))]
pub fn configure_isolated_process_group(_cmd: &mut Command) {}

struct ManagedBlindChild {
    child: Child,
    _job: Option<JobHandle>,
}

/// Wave R4-9 / R4-15 · 活跃受控子进程与 Job Object 注册表（供锁屏 / 停服 / 吊销一键级联强杀）。
static ACTIVE_BLIND_CHILDREN: OnceLock<Mutex<HashMap<u32, Arc<Mutex<Option<ManagedBlindChild>>>>>> =
    OnceLock::new();

fn active_children_registry() -> &'static Mutex<HashMap<u32, Arc<Mutex<Option<ManagedBlindChild>>>>>
{
    ACTIVE_BLIND_CHILDREN.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
fn active_child_test_owners() -> &'static Mutex<HashMap<u32, std::thread::ThreadId>> {
    static OWNERS: OnceLock<Mutex<HashMap<u32, std::thread::ThreadId>>> = OnceLock::new();
    OWNERS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
fn record_active_child_owner(pid: u32) {
    if let Ok(mut owners) = active_child_test_owners().lock() {
        owners.insert(pid, std::thread::current().id());
    }
}

#[cfg(test)]
fn forget_active_child_owner(pid: u32) {
    if let Ok(mut owners) = active_child_test_owners().lock() {
        owners.remove(&pid);
    }
}

/// 强杀全部正在运行中的盲句柄受控子进程树（锁屏 / 停服 / 一键吊销联动调用）。
pub fn kill_all_active_children() -> u32 {
    let entries: Vec<Arc<Mutex<Option<ManagedBlindChild>>>> = {
        let mut guard = active_children_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(test)]
        let collected = {
            // 测试并行隔离：未显式持有 kill-switch 测试守卫的线程（如并发 runtime.lock 停服）
            // 只能回收本线程注册的测试子进程；delivery kill 测试持有守卫时保留全量强杀语义。
            if test_child_gate::current_thread_holds_gate() {
                let drained: Vec<(u32, Arc<Mutex<Option<ManagedBlindChild>>>)> =
                    guard.drain().collect();
                if let Ok(mut owners) = active_child_test_owners().lock() {
                    for (pid, _) in &drained {
                        owners.remove(pid);
                    }
                }
                drained.into_iter().map(|(_, handle)| handle).collect()
            } else {
                let current = std::thread::current().id();
                let owned_pids: Vec<u32> = {
                    let guard_owners = active_child_test_owners()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard_owners
                        .iter()
                        .filter(|(_, owner)| **owner == current)
                        .map(|(pid, _)| *pid)
                        .collect()
                };
                let mut owned_entries = Vec::new();
                for pid in owned_pids {
                    forget_active_child_owner(pid);
                    if let Some(handle) = guard.remove(&pid) {
                        owned_entries.push(handle);
                    }
                }
                owned_entries
            }
        };
        #[cfg(not(test))]
        let collected = guard.drain().map(|(_, handle)| handle).collect();
        collected
    };
    let mut killed = 0u32;
    for handle in entries {
        let mut child_guard = handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut managed) = child_guard.take() {
            // 先丢弃 JobHandle 触发 Windows 内核级联回收整棵进程树，再兜底 kill + wait。
            drop(managed._job.take());
            let _ = managed.child.kill();
            let _ = managed.child.wait();
            killed = killed.saturating_add(1);
        }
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
pub fn apply_cleanroom_env(cmd: &mut Command) {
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
    configure_isolated_process_group(&mut cmd);
    cmd.env(&clean_env, secret.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| IpcError::storage(format!("启动受控子进程失败: {e}")))?;

    let pid = child.id();
    let job_handle = match JobHandle::new_kill_on_close() {
        Ok(job) => {
            if job.assign_child(&child).is_ok() {
                Some(job)
            } else {
                // 若宿主环境处于不可嵌套 Job，则安全退回既有 child.kill() 路径。
                None
            }
        }
        Err(_) => None,
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|s| read_bounded_stream(s, MAX_BLIND_EXEC_OUTPUT_BYTES));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| read_bounded_stream(s, MAX_BLIND_EXEC_OUTPUT_BYTES));

    let child_arc = Arc::new(Mutex::new(Some(ManagedBlindChild {
        child,
        _job: job_handle,
    })));
    {
        let mut reg = active_children_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.insert(pid, Arc::clone(&child_arc));
        #[cfg(test)]
        record_active_child_owner(pid);
    }

    let deadline = Instant::now() + Duration::from_secs(capped_timeout);
    let mut timed_out = false;
    let exit_code = loop {
        let poll_res = {
            let mut guard = child_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_mut() {
                Some(managed) => match managed.child.try_wait() {
                    Ok(Some(status)) => {
                        *guard = None;
                        Some(status.code().unwrap_or(-1))
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            timed_out = true;
                            if let Some(mut m) = guard.take() {
                                drop(m._job.take());
                                let _ = m.child.kill();
                                let _ = m.child.wait();
                            }
                            Some(-1)
                        } else {
                            None
                        }
                    }
                    Err(_) => {
                        if let Some(mut m) = guard.take() {
                            drop(m._job.take());
                            let _ = m.child.kill();
                            let _ = m.child.wait();
                        }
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
        #[cfg(test)]
        forget_active_child_owner(pid);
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

/// Wave R4-15 · 解析 `exec.cli` 凭据目标：支持 `credential_ref: "av://entity/<id>/<field>"`（兼容 `av://<id>/<field>`），
/// 未传 `credential_ref` 时 100% 兼容既有 `entity_id` / `secret_kind`。
#[allow(dead_code)]
pub fn resolve_cli_credential_target(
    credential_ref: Option<&str>,
    entity_id: Option<&str>,
    fallback_kind: SecretKind,
) -> Result<(String, String, SecretKind), IpcError> {
    if let Some(raw_ref) = credential_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let ptr = crate::core::mcp_server::parse_av_pointer(raw_ref)
            .map_err(IpcError::invalid_argument)?;
        let kind = crate::core::mcp_server::av_pointer_field_to_secret_kind(&ptr.field)?;
        validate_blind_secret_kind(&kind)?;
        return Ok((ptr.entity_id, ptr.field, kind));
    }
    let eid = entity_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IpcError::invalid_argument("缺少 entity_id 或 credential_ref"))?;
    validate_blind_secret_kind(&fallback_kind)?;
    let field = match fallback_kind {
        SecretKind::ApiKey => "api_key",
        SecretKind::Password => "password",
        SecretKind::OauthToken => "oauth_token",
        _ => "secret",
    };
    Ok((eid.to_string(), field.to_string(), fallback_kind))
}

/// Wave R4-15 · 接入 `av://` 指针与 `CredRotationTracker` 热轮换审计的 `exec.cli` 包装入口。
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn execute_blind_command_with_rotation(
    manager: &crate::core::mcp_server::McpHostManager,
    client_id: &str,
    credential_ref: Option<&str>,
    entity_id: Option<&str>,
    fallback_kind: SecretKind,
    program: &str,
    args: &[String],
    env_var_name: &str,
    secret: &Zeroizing<String>,
    active_mail_otps: &[Zeroizing<String>],
    timeout_secs: u64,
    now_ms: i64,
) -> Result<(ExecBlindHandleResponse, bool), IpcError> {
    let (resolved_eid, resolved_field, _) =
        resolve_cli_credential_target(credential_ref, entity_id, fallback_kind)?;
    let cred_fp = crate::core::mcp_server::compute_credential_sha256_12(secret.as_str());
    let rotation = manager.observe_credential_injection(
        now_ms,
        client_id,
        &resolved_eid,
        &resolved_field,
        &cred_fp,
    );
    let resp = execute_blind_command(
        program,
        args,
        env_var_name,
        secret,
        active_mail_otps,
        timeout_secs,
        now_ms,
    )?;
    Ok((resp, rotation.rotated))
}

#[cfg(test)]
mod test_child_gate {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    static GATE: OnceLock<Mutex<()>> = OnceLock::new();

    thread_local! {
        static GATE_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    pub(crate) struct ActiveChildrenTestGuard {
        _guard: MutexGuard<'static, ()>,
    }

    impl Drop for ActiveChildrenTestGuard {
        fn drop(&mut self) {
            GATE_HELD.with(|held| held.set(false));
        }
    }

    pub(crate) fn acquire() -> ActiveChildrenTestGuard {
        let guard = GATE
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        GATE_HELD.with(|held| held.set(true));
        ActiveChildrenTestGuard { _guard: guard }
    }

    /// 当前线程是否显式持有 kill-switch 测试守卫（delivery kill 测试持有期间允许跨线程全量强杀）。
    pub(crate) fn current_thread_holds_gate() -> bool {
        GATE_HELD.with(|held| held.get())
    }
}

#[cfg(test)]
pub(crate) fn test_active_children_guard() -> test_child_gate::ActiveChildrenTestGuard {
    test_child_gate::acquire()
}

#[cfg(test)]
mod cleanroom_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_job_object_kills_child_tree_on_drop() {
        let mut child = Command::new("node")
            .args(["-e", "setTimeout(() => {}, 30000)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper child");

        let job = JobHandle::new_kill_on_close().expect("create windows job object");
        job.assign_child(&child)
            .expect("assign child to windows job object");

        // 确认托管期间子进程存活
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "child should still be running while JobHandle is alive"
        );

        // 提前 drop JobHandle，OS 内核应立即级联终止受托管子进程
        drop(job);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(
            exited,
            "child process must be terminated immediately when JobHandle is dropped"
        );
    }

    #[test]
    fn execute_blind_command_clears_host_env_and_scrubs_injected_secret() {
        let _guard = test_active_children_guard();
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
            MAX_BLIND_EXEC_TIMEOUT_SECS,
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

#[cfg(test)]
mod argv_lease_tests {
    use super::*;
    use crate::core::mcp_server::McpHostManager;

    #[test]
    fn argv_sha256_is_canonical_and_locks_known_vector() {
        let args = vec!["status".to_string()];
        let digest = argv_sha256_hex("git", &args).unwrap();
        assert_eq!(
            digest,
            "15b47992ef93bf8f8ed8539d455d4cda7b7668b8298002f332480799fe618e4f"
        );
        let from_array = argv_sha256_from_array(&["git".to_string(), "status".to_string()]).unwrap();
        assert_eq!(digest, from_array);

        let bindings = vec!["OPENAI_API_KEY=av://ent_demo/api_key".to_string()];
        let binding_hash = cli_session_binding_sha256("git", &args, &bindings).unwrap();
        assert_eq!(
            binding_hash,
            "94a87e5046a871ef420f2c62141812ab6f3cf8fc538d4c1c0096d53aeff94032"
        );
        let reordered = vec![
            "OTHER=av://ent_x/password".to_string(),
            "OPENAI_API_KEY=av://ent_demo/api_key".to_string(),
        ];
        let reordered2 = vec![
            "OPENAI_API_KEY=av://ent_demo/api_key".to_string(),
            "OTHER=av://ent_x/password".to_string(),
        ];
        assert_eq!(
            cli_session_binding_sha256("git", &args, &reordered).unwrap(),
            cli_session_binding_sha256("git", &args, &reordered2).unwrap()
        );
    }

    #[test]
    fn exec_cli_session_lease_binds_full_argv_and_is_cleared_on_stop() {
        let mgr = McpHostManager::new();
        let now_ms = 1_790_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, _token) = mgr
            .add_whitelisted_client("cli-agent", "CLI Agent", now_ms)
            .unwrap();

        let bindings = vec!["OPENAI_API_KEY=av://ent_demo/api_key".to_string()];
        let approved_argv = vec!["status".to_string()];
        let approved_hash = cli_session_binding_sha256("git", &approved_argv, &bindings).unwrap();

        let lease = mgr
            .issue_session_approval_lease(
                "cli-agent",
                "exec.cli",
                &approved_hash,
                15 * 60 * 1000,
                now_ms,
                "git status",
            )
            .expect("issue 15m session lease");
        assert_eq!(lease.expires_at_ms, now_ms + 15 * 60 * 1000);

        // 精确命中：同 argv + 同绑定指针放行
        assert!(mgr
            .match_session_approval_lease("cli-agent", "exec.cli", &approved_hash, now_ms + 1_000)
            .is_some());

        // 追加标志位：["git","status","--ignored"] 未命中
        let extra_flag_hash = cli_session_binding_sha256(
            "git",
            &["status".to_string(), "--ignored".to_string()],
            &bindings,
        )
        .unwrap();
        assert_ne!(approved_hash, extra_flag_hash);
        assert!(mgr
            .match_session_approval_lease(
                "cli-agent",
                "exec.cli",
                &extra_flag_hash,
                now_ms + 1_000
            )
            .is_none());

        // 换程序：["curl", "..."] 未命中
        let curl_hash =
            cli_session_binding_sha256("curl", &approved_argv, &bindings).unwrap();
        assert_ne!(approved_hash, curl_hash);
        assert!(mgr
            .match_session_approval_lease("cli-agent", "exec.cli", &curl_hash, now_ms + 1_000)
            .is_none());

        // 换绑定指针：同样 argv 但不同 av:// 指针未命中
        let other_binding = vec!["GITHUB_TOKEN=av://ent_other/oauth_token".to_string()];
        let other_binding_hash =
            cli_session_binding_sha256("git", &approved_argv, &other_binding).unwrap();
        assert_ne!(approved_hash, other_binding_hash);
        assert!(mgr
            .match_session_approval_lease(
                "cli-agent",
                "exec.cli",
                &other_binding_hash,
                now_ms + 1_000
            )
            .is_none());

        // 跨客户端不命中
        assert!(mgr
            .match_session_approval_lease(
                "other-agent",
                "exec.cli",
                &approved_hash,
                now_ms + 1_000
            )
            .is_none());

        // 15m 到期自动失效
        assert!(mgr
            .match_session_approval_lease(
                "cli-agent",
                "exec.cli",
                &approved_hash,
                lease.expires_at_ms + 1
            )
            .is_none());

        // 重签后锁屏（stop）瞬间清零
        mgr.issue_session_approval_lease(
            "cli-agent",
            "exec.cli",
            &approved_hash,
            60 * 60 * 1000,
            now_ms,
            "git status 1h",
        )
        .unwrap();
        assert!(mgr.has_active_session_approval_scope("cli-agent", "exec.cli", now_ms + 10));
        mgr.stop(now_ms + 20);
        assert!(!mgr.has_active_session_approval_scope("cli-agent", "exec.cli", now_ms + 20));
        assert!(mgr
            .match_session_approval_lease("cli-agent", "exec.cli", &approved_hash, now_ms + 20)
            .is_none());
        assert!(mgr.list_session_approval_leases(now_ms + 20).is_empty());
    }
}
