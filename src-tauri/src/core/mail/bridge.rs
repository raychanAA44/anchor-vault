//! 主进程侧 `mail-bridge` 侧车协议、受监督进程与 Win32 Job Object 生命周期。
//!
//! 安全边界：
//! * 可执行文件只允许位于 `current_exe()` 同目录（canonicalized），绝不搜索 `PATH`；
//! * Windows 以 `CREATE_SUSPENDED` 创建，先绑定 Job Object（KILL_ON_JOB_CLOSE）再 `ResumeThread`；
//! * 活动子进程注册进 `VaultRuntime`，锁屏时由 `lock()` 在状态锁外终止并 wait 到 0。

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::ipc::{mail_bridge_sidecar_filename, IpcError};

pub const BRIDGE_PROTOCOL_VERSION: &str = "av-mail-bridge/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeTlsMode {
    ImplicitTls,
    Starttls,
    None,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ProxyEndpointFrame {
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for ProxyEndpointFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyEndpointFrame")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// 发往侧车的同步帧。口令仅在进程内存与匿名管道中短暂存在。
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SyncChannelFrame {
    pub channel_id: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: BridgeTlsMode,
    pub username: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyEndpointFrame>,
    pub folder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    pub last_uid: u32,
    pub max_messages: u32,
    pub is_proton_bridge: bool,
}

impl std::fmt::Debug for SyncChannelFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncChannelFrame")
            .field("channel_id", &self.channel_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("proxy", &self.proxy)
            .field("folder", &self.folder)
            .field("uidvalidity", &self.uidvalidity)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("is_proton_bridge", &self.is_proton_bridge)
            .finish()
    }
}

impl Drop for SyncChannelFrame {
    fn drop(&mut self) {
        self.password.zeroize();
        if let Some(proxy) = self.proxy.as_mut() {
            if let Some(password) = proxy.password.as_mut() {
                password.zeroize();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeRequest {
    Handshake { protocol_version: String },
    SyncChannel(SyncChannelFrame),
    Shutdown,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BridgeResponse {
    HandshakeAck {
        protocol_version: String,
        accepted: bool,
    },
    SyncStarted {
        channel_id: String,
    },
    SyncMessage {
        channel_id: String,
        uidvalidity: u32,
        uid: u32,
        raw_message_base64: String,
    },
    SyncCompleted {
        channel_id: String,
        uidvalidity: u32,
        fetched_count: u32,
        uidvalidity_reset: bool,
    },
    ShutdownAck,
    Error {
        code: String,
        message: String,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeFetchedMessage {
    pub uid: u32,
    pub raw_eml: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeSyncOutcome {
    pub uidvalidity: u32,
    pub uidvalidity_reset: bool,
    pub messages: Vec<BridgeFetchedMessage>,
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, IpcError> {
    let trimmed = input.trim();
    if trimmed.len() % 4 != 0 {
        return Err(IpcError::validation_failed("sidecar Base64 长度非法"));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut values = [0u8; 4];
        let mut padding = 0;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                values[index] = 0;
                padding += 1;
            } else {
                values[index] = base64_value(*byte)
                    .ok_or_else(|| IpcError::validation_failed("sidecar Base64 包含非法字符"))?;
            }
        }
        if padding > 2 {
            return Err(IpcError::validation_failed("sidecar Base64 填充非法"));
        }
        let triple = ((values[0] as u32) << 18)
            | ((values[1] as u32) << 12)
            | ((values[2] as u32) << 6)
            | values[3] as u32;
        out.push(((triple >> 16) & 0xff) as u8);
        if padding < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if padding < 1 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

/// 严格定位当前可执行文件同目录下的侧车，禁止 `PATH` 搜索或父目录逃逸。
pub fn resolve_bridge_executable() -> Result<PathBuf, IpcError> {
    let current = std::env::current_exe()
        .map_err(|err| IpcError::storage(format!("读取 current_exe 失败: {err}")))?;
    let parent = current
        .parent()
        .ok_or_else(|| IpcError::storage("current_exe 没有父目录"))?;
    let parent = parent
        .canonicalize()
        .map_err(|err| IpcError::storage(format!("规范化可执行文件目录失败: {err}")))?;

    let mut names = Vec::new();
    let plain = if cfg!(windows) {
        "mail-bridge.exe"
    } else {
        "mail-bridge"
    };
    names.push(plain.to_string());
    let triple = option_env!("TAURI_ENV_TARGET_TRIPLE")
        .map(str::to_string)
        .or_else(|| std::env::var("TAURI_ENV_TARGET_TRIPLE").ok());
    if let Some(triple) = triple {
        if let Ok(name) = mail_bridge_sidecar_filename(&triple) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }

    for name in names {
        let candidate = parent.join(&name);
        if candidate.is_file() {
            let canonical = candidate
                .canonicalize()
                .map_err(|err| IpcError::storage(format!("规范化 sidecar 路径失败: {err}")))?;
            if canonical.parent() == Some(parent.as_path()) {
                return Ok(canonical);
            }
        }
    }
    Err(IpcError::not_found(format!(
        "未在 {} 同目录找到 mail-bridge 侧车（拒绝 PATH 搜索）",
        parent.display()
    )))
}

static NEXT_BRIDGE_ID: AtomicU64 = AtomicU64::new(1);

enum RawProcess {
    #[cfg(windows)]
    Win32 { process: isize, job: isize },
    #[cfg(not(windows))]
    Std(std::process::Child),
    #[cfg(test)]
    TestChild(std::process::Child),
}

impl RawProcess {
    fn terminate_and_wait(&mut self) {
        match self {
            #[cfg(windows)]
            RawProcess::Win32 { process, job } => unsafe {
                if *process != 0 {
                    win32::TerminateProcess(*process as win32::Handle, 1);
                    win32::WaitForSingleObject(*process as win32::Handle, win32::INFINITE);
                    win32::CloseHandle(*process as win32::Handle);
                    *process = 0;
                }
                if *job != 0 {
                    win32::CloseHandle(*job as win32::Handle);
                    *job = 0;
                }
            },
            #[cfg(not(windows))]
            RawProcess::Std(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(test)]
            RawProcess::TestChild(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// 已注册到运行时的活动侧车句柄；`terminate_and_wait` 可被锁屏路径与命令路径并发调用。
pub struct ActiveBridge {
    id: u64,
    process: Mutex<Option<RawProcess>>,
}

impl ActiveBridge {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn terminate_and_wait(&self) {
        let mut guard = self
            .process
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut process) = guard.take() {
            process.terminate_and_wait();
        }
    }

    pub fn mark_finished(&self) {
        let mut guard = self
            .process
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut process) = guard.take() {
            match &mut process {
                #[cfg(windows)]
                RawProcess::Win32 { process, job } => unsafe {
                    if *process != 0 {
                        win32::WaitForSingleObject(*process as win32::Handle, 30_000);
                        win32::CloseHandle(*process as win32::Handle);
                        *process = 0;
                    }
                    if *job != 0 {
                        win32::CloseHandle(*job as win32::Handle);
                        *job = 0;
                    }
                },
                #[cfg(not(windows))]
                RawProcess::Std(child) => {
                    let _ = child.wait();
                }
                #[cfg(test)]
                RawProcess::TestChild(child) => {
                    let _ = child.wait();
                }
            }
        }
    }

    #[cfg(test)]
    pub fn from_test_child(child: std::process::Child) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_BRIDGE_ID.fetch_add(1, Ordering::SeqCst),
            process: Mutex::new(Some(RawProcess::TestChild(child))),
        })
    }
}

impl Drop for ActiveBridge {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

fn response_kind(response: &BridgeResponse) -> &'static str {
    match response {
        BridgeResponse::HandshakeAck { .. } => "handshake_ack",
        BridgeResponse::SyncStarted { .. } => "sync_started",
        BridgeResponse::SyncMessage { .. } => "sync_message",
        BridgeResponse::SyncCompleted { .. } => "sync_completed",
        BridgeResponse::ShutdownAck => "shutdown_ack",
        BridgeResponse::Error { .. } => "error",
    }
}

pub struct BridgeIo {
    pub stdin: Box<dyn Write + Send>,
    pub stdout: BufReader<Box<dyn Read + Send>>,
}

impl BridgeIo {
    fn write_line<T: Serialize>(&mut self, value: &T) -> Result<(), IpcError> {
        let mut line = serde_json::to_string(value)
            .map_err(|err| IpcError::storage(format!("sidecar 协议序列化失败: {err}")))?;
        let result = self
            .stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|err| IpcError::storage(format!("写入 sidecar 失败: {err}")));
        line.zeroize();
        result
    }

    pub fn read_response(&mut self) -> Result<BridgeResponse, IpcError> {
        let mut line = String::new();
        let read = self
            .stdout
            .read_line(&mut line)
            .map_err(|err| IpcError::storage(format!("读取 sidecar 失败: {err}")))?;
        if read == 0 {
            line.zeroize();
            return Err(IpcError::storage("sidecar 提前关闭 stdout"));
        }
        let parsed = serde_json::from_str(line.trim())
            .map_err(|err| IpcError::storage(format!("sidecar 协议帧无法解析: {err}")));
        line.zeroize();
        parsed
    }

    pub fn handshake(&mut self) -> Result<(), IpcError> {
        self.write_line(&BridgeRequest::Handshake {
            protocol_version: BRIDGE_PROTOCOL_VERSION.to_string(),
        })?;
        match self.read_response()? {
            BridgeResponse::HandshakeAck {
                protocol_version,
                accepted: true,
            } if protocol_version == BRIDGE_PROTOCOL_VERSION => Ok(()),
            BridgeResponse::HandshakeAck { .. } => Err(IpcError::conflict(
                "mail-bridge 协议版本不匹配，拒绝继续发送凭据",
            )),
            BridgeResponse::Error { code, message } => Err(IpcError::storage(format!(
                "mail-bridge 握手失败 [{code}]: {message}"
            ))),
            other => Err(IpcError::storage(format!(
                "mail-bridge 握手返回意外帧: {}",
                response_kind(&other)
            ))),
        }
    }

    pub fn sync(&mut self, frame: SyncChannelFrame) -> Result<BridgeSyncOutcome, IpcError> {
        self.write_line(&BridgeRequest::SyncChannel(frame))?;
        let mut messages = Vec::new();
        loop {
            match self.read_response()? {
                BridgeResponse::SyncStarted { .. } => {}
                BridgeResponse::SyncMessage {
                    uid,
                    raw_message_base64,
                    ..
                } => {
                    messages.push(BridgeFetchedMessage {
                        uid,
                        raw_eml: base64_decode(&raw_message_base64)?,
                    });
                }
                BridgeResponse::SyncCompleted {
                    uidvalidity,
                    fetched_count,
                    uidvalidity_reset,
                    ..
                } => {
                    if fetched_count as usize != messages.len() {
                        return Err(IpcError::storage(format!(
                            "mail-bridge 报文数量不一致：声明 {fetched_count}，实际 {}",
                            messages.len()
                        )));
                    }
                    return Ok(BridgeSyncOutcome {
                        uidvalidity,
                        uidvalidity_reset,
                        messages,
                    });
                }
                BridgeResponse::Error { code, message } => {
                    return Err(IpcError::storage(format!(
                        "mail-bridge 同步失败 [{code}]: {message}"
                    )))
                }
                other => {
                    return Err(IpcError::storage(format!(
                        "mail-bridge 同步返回意外帧: {}",
                        response_kind(&other)
                    )))
                }
            }
        }
    }

    pub fn shutdown(&mut self) -> Result<(), IpcError> {
        self.write_line(&BridgeRequest::Shutdown)?;
        match self.read_response()? {
            BridgeResponse::ShutdownAck => Ok(()),
            other => Err(IpcError::storage(format!(
                "mail-bridge 关闭返回意外帧: {}",
                response_kind(&other)
            ))),
        }
    }
}

pub fn spawn_supervised() -> Result<(Arc<ActiveBridge>, BridgeIo), IpcError> {
    let executable = resolve_bridge_executable()?;
    #[cfg(windows)]
    {
        let (process, io) = win32::spawn(&executable)?;
        Ok((
            Arc::new(ActiveBridge {
                id: NEXT_BRIDGE_ID.fetch_add(1, Ordering::SeqCst),
                process: Mutex::new(Some(process)),
            }),
            io,
        ))
    }
    #[cfg(not(windows))]
    {
        use std::process::{Command, Stdio};
        let mut child = Command::new(&executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| IpcError::storage(format!("启动 mail-bridge 失败: {err}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| IpcError::storage("mail-bridge stdin 不可用"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| IpcError::storage("mail-bridge stdout 不可用"))?;
        Ok((
            Arc::new(ActiveBridge {
                id: NEXT_BRIDGE_ID.fetch_add(1, Ordering::SeqCst),
                process: Mutex::new(Some(RawProcess::Std(child))),
            }),
            BridgeIo {
                stdin: Box::new(stdin),
                stdout: BufReader::new(Box::new(stdout)),
            },
        ))
    }
}

#[cfg(windows)]
mod win32 {
    use std::ffi::{c_void, OsStr};
    use std::fs::File;
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;

    use super::{BridgeIo, RawProcess};
    use crate::ipc::IpcError;

    pub type Bool = i32;
    pub type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const CREATE_SUSPENDED: u32 = 0x4;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    pub const INFINITE: u32 = 0xffff_ffff;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: Bool,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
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
    struct JobObjectExtendedLimitInformation {
        basic: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(
            read_pipe: *mut Handle,
            write_pipe: *mut Handle,
            pipe_attributes: *const SecurityAttributes,
            size: u32,
        ) -> Bool;
        fn SetHandleInformation(object: Handle, mask: u32, flags: u32) -> Bool;
        fn CreateProcessW(
            application_name: *const u16,
            command_line: *mut u16,
            process_attributes: *const SecurityAttributes,
            thread_attributes: *const SecurityAttributes,
            inherit_handles: Bool,
            creation_flags: u32,
            environment: *const c_void,
            current_directory: *const u16,
            startup_info: *const StartupInfoW,
            process_information: *mut ProcessInformation,
        ) -> Bool;
        fn ResumeThread(thread: Handle) -> u32;
        fn CreateJobObjectW(attributes: *const SecurityAttributes, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> Bool;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
        pub fn TerminateProcess(process: Handle, exit_code: u32) -> Bool;
        pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        pub fn CloseHandle(object: Handle) -> Bool;
    }

    fn wide(path: &OsStr) -> Vec<u16> {
        path.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn last_error(context: &str) -> IpcError {
        IpcError::storage(format!(
            "{context} 失败（Win32 错误码 {}）",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        ))
    }

    unsafe fn close_handle(handle: &mut Handle) {
        if *handle != std::ptr::null_mut() && *handle != INVALID_HANDLE_VALUE {
            CloseHandle(*handle);
            *handle = std::ptr::null_mut();
        }
    }

    pub fn spawn(executable: &std::path::Path) -> Result<(RawProcess, BridgeIo), IpcError> {
        unsafe {
            let inherit = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: ptr::null_mut(),
                b_inherit_handle: 1,
            };

            let mut child_stdin_read: Handle = std::ptr::null_mut();
            let mut parent_stdin_write: Handle = std::ptr::null_mut();
            let mut parent_stdout_read: Handle = std::ptr::null_mut();
            let mut child_stdout_write: Handle = std::ptr::null_mut();
            let mut parent_stderr_read: Handle = std::ptr::null_mut();
            let mut child_stderr_write: Handle = std::ptr::null_mut();

            if CreatePipe(&mut child_stdin_read, &mut parent_stdin_write, &inherit, 0) == 0 {
                return Err(last_error("CreatePipe(stdin)"));
            }
            if CreatePipe(
                &mut parent_stdout_read,
                &mut child_stdout_write,
                &inherit,
                0,
            ) == 0
            {
                close_handle(&mut child_stdin_read);
                close_handle(&mut parent_stdin_write);
                return Err(last_error("CreatePipe(stdout)"));
            }
            if CreatePipe(
                &mut parent_stderr_read,
                &mut child_stderr_write,
                &inherit,
                0,
            ) == 0
            {
                close_handle(&mut child_stdin_read);
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut child_stdout_write);
                return Err(last_error("CreatePipe(stderr)"));
            }

            // 父进程端绝不继承给子进程。
            SetHandleInformation(parent_stdin_write, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(parent_stdout_read, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(parent_stderr_read, HANDLE_FLAG_INHERIT, 0);

            let application = wide(executable.as_os_str());
            let quoted = format!("\"{}\"", executable.display());
            let mut command_line = wide(OsStr::new(&quoted));
            let current_dir = executable
                .parent()
                .map(|parent| wide(parent.as_os_str()))
                .unwrap_or_else(|| vec![0u16]);

            let mut startup: StartupInfoW = std::mem::zeroed();
            startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
            startup.dw_flags = STARTF_USESTDHANDLES;
            startup.h_std_input = child_stdin_read;
            startup.h_std_output = child_stdout_write;
            startup.h_std_error = child_stderr_write;
            let mut info: ProcessInformation = std::mem::zeroed();

            let created = CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                ptr::null(),
                current_dir.as_ptr(),
                &startup,
                &mut info,
            );
            close_handle(&mut child_stdin_read);
            close_handle(&mut child_stdout_write);
            close_handle(&mut child_stderr_write);
            if created == 0 {
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut parent_stderr_read);
                return Err(last_error("CreateProcessW"));
            }

            let fail = |context: &str, process: Handle, thread: Handle, job: &mut Handle| {
                if *job != std::ptr::null_mut() {
                    close_handle(job);
                }
                if thread != std::ptr::null_mut() {
                    CloseHandle(thread);
                }
                if process != std::ptr::null_mut() {
                    TerminateProcess(process, 1);
                    WaitForSingleObject(process, INFINITE);
                    CloseHandle(process);
                }
                last_error(context)
            };

            let mut job = CreateJobObjectW(ptr::null(), ptr::null());
            if job == std::ptr::null_mut() {
                let err = fail("CreateJobObjectW", info.h_process, info.h_thread, &mut job);
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut parent_stderr_read);
                return Err(err);
            }

            let mut limits: JobObjectExtendedLimitInformation = std::mem::zeroed();
            limits.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &limits as *const _ as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            ) == 0
            {
                let err = fail(
                    "SetInformationJobObject",
                    info.h_process,
                    info.h_thread,
                    &mut job,
                );
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut parent_stderr_read);
                return Err(err);
            }
            if AssignProcessToJobObject(job, info.h_process) == 0 {
                let err = fail(
                    "AssignProcessToJobObject",
                    info.h_process,
                    info.h_thread,
                    &mut job,
                );
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut parent_stderr_read);
                return Err(err);
            }

            // 关键顺序：先绑定 Job，再恢复线程。
            if ResumeThread(info.h_thread) == u32::MAX {
                let err = fail("ResumeThread", info.h_process, info.h_thread, &mut job);
                close_handle(&mut parent_stdin_write);
                close_handle(&mut parent_stdout_read);
                close_handle(&mut parent_stderr_read);
                return Err(err);
            }
            CloseHandle(info.h_thread);

            let stdin = File::from_raw_handle(parent_stdin_write as _);
            let stdout = File::from_raw_handle(parent_stdout_read as _);
            let stderr = File::from_raw_handle(parent_stderr_read as _);
            // 侧车 stderr 仅用于崩溃诊断，后台排空避免管道写满阻塞。
            std::thread::spawn(move || {
                let mut stderr = stderr;
                let mut sink = [0u8; 4096];
                while let Ok(read) = stderr.read(&mut sink) {
                    if read == 0 {
                        break;
                    }
                }
            });

            Ok((
                RawProcess::Win32 {
                    process: info.h_process as isize,
                    job: job as isize,
                },
                BridgeIo {
                    stdin: Box::new(stdin),
                    stdout: std::io::BufReader::new(Box::new(stdout)),
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decodes_rfc4648_vectors() {
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert!(base64_decode("!!!!").is_err());
    }

    #[test]
    fn executable_lookup_never_uses_path() {
        // 单元测试二进制目录通常没有侧车；错误必须是 not_found 而不是找到 PATH 中的同名程序。
        match resolve_bridge_executable() {
            Ok(path) => {
                let parent = std::env::current_exe()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .canonicalize()
                    .unwrap();
                assert_eq!(path.parent(), Some(parent.as_path()));
            }
            Err(err) => assert_eq!(err.code, crate::ipc::IpcErrorCode::NotFound),
        }
    }

    #[test]
    fn active_bridge_terminate_and_wait_is_idempotent() {
        let child = if cfg!(windows) {
            std::process::Command::new("cmd.exe")
                .args(["/C", "ping -n 30 127.0.0.1 >nul"])
                .spawn()
                .unwrap()
        } else {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let bridge = ActiveBridge::from_test_child(child);
        bridge.terminate_and_wait();
        bridge.terminate_and_wait();
        bridge.mark_finished();
    }
}
