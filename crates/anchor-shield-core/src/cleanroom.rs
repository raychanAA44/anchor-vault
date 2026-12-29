//! 受控子进程净室隔离与跨平台进程树强杀纯核（零 Tauri / 零 SQLCipher / 零网络）。

use std::process::Command;
#[cfg(not(windows))]
use std::process::Child;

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

/// 纯核校验错误：宿主 `anchor-vault` 在兼容层映射为 `IpcError`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramValidationError {
    /// 空值 / 超长 / 非法控制字符（对应宿主 `ValidationFailed`）。
    Invalid(String),
    /// 禁止通过 Shell 解释器执行（对应宿主 `Forbidden` + `MCP_BLIND_EXEC_SHELL_FORBIDDEN`）。
    ForbiddenShell(String),
}

impl ProgramValidationError {
    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(message) | Self::ForbiddenShell(message) => message,
        }
    }
}

impl std::fmt::Display for ProgramValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ProgramValidationError {}

/// 剥离路径前缀并提取小写程序名，严格拦截常见 Shell 解释器，阻断参数注入。
pub fn validate_allowed_program(raw: &str) -> Result<String, ProgramValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ProgramValidationError::Invalid(
            "allowed_program 不能为空且长度不得超过 512".to_string(),
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(ProgramValidationError::Invalid(
            "allowed_program 包含非法控制字符".to_string(),
        ));
    }
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    if basename.contains(':') {
        return Err(ProgramValidationError::Invalid(
            "allowed_program must not contain ':' (Windows NTFS ADS variant)".to_string(),
        ));
    }
    let normalized = basename.trim_end_matches(['.', ' ']).to_string();
    let stem = normalized
        .strip_suffix(".exe")
        .or_else(|| normalized.strip_suffix(".cmd"))
        .or_else(|| normalized.strip_suffix(".bat"))
        .or_else(|| normalized.strip_suffix(".com"))
        .unwrap_or(&normalized);
    if normalized.is_empty()
        || FORBIDDEN_SHELL_BASENAMES
            .iter()
            .any(|shell| *shell == normalized || *shell == stem)
    {
        return Err(ProgramValidationError::ForbiddenShell(format!(
            "禁止通过 Shell 解释器执行盲句柄: {normalized}"
        )));
    }
    Ok(trimmed.to_string())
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

#[cfg(test)]
mod cleanroom_tests {
    use super::*;
    #[cfg(windows)]
    use std::process::{Command, Stdio};
    #[cfg(windows)]
    use std::time::{Duration, Instant};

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
    fn validate_allowed_program_rejects_trailing_dot_space_and_ads_variants() {
        for raw in [
            "cmd.exe.",
            "C:\\Windows\\System32\\cmd.exe.",
            "pwsh.exe .",
            "powershell.exe .",
            "cmd",
            "bash.exe.",
            "CMD.EXE.",
            "cmd.exe   ",
            "C:\\Windows\\System32\\cmd.exe.. .",
            "powershell.com",
            "pwsh.cmd.",
            "cmd.bat",
        ] {
            let err = validate_allowed_program(raw).expect_err(raw);
            assert!(
                matches!(err, ProgramValidationError::ForbiddenShell(_)),
                "raw={raw} err={err:?}"
            );
        }
        for raw in [
            "cmd.exe:stream",
            "C:\\Windows\\System32\\cmd.exe:ads",
            "cmd.exe::$DATA",
        ] {
            let err = validate_allowed_program(raw).expect_err(raw);
            assert!(
                matches!(err, ProgramValidationError::Invalid(_)),
                "raw={raw} err={err:?}"
            );
        }
        assert!(validate_allowed_program("node").is_ok());
        assert!(validate_allowed_program("git").is_ok());
    }
}
