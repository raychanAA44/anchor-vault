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

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(windows)]
fn mask_grants_write(mask: u32) -> bool {
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_APPEND_DATA: u32 = 0x0004;
    const FILE_WRITE_EA: u32 = 0x0010;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    mask & (FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL)
        != 0
}

#[cfg(windows)]
fn validate_windows_dacl(path: &std::path::Path) -> Result<(), IpcError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const WIN_WORLD_SID: u32 = 1;
    const WIN_BUILTIN_USERS_SID: u32 = 27;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            sid_owner: *mut *mut c_void,
            sid_group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn CreateWellKnownSid(
            well_known_sid_type: u32,
            domain_sid: *const c_void,
            sid: *mut c_void,
            cb_sid: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            acl: *const c_void,
            acl_information: *mut c_void,
            acl_information_length: u32,
            acl_information_class: u32,
        ) -> i32;
        fn GetAce(acl: *const c_void, ace_index: u32, ace: *mut *mut c_void) -> i32;
        fn EqualSid(sid1: *const c_void, sid2: *const c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut dacl: *mut c_void = ptr::null_mut();
    let mut sd: *mut c_void = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return Err(IpcError::storage(format!(
            "读取 mail-bridge 路径 DACL 失败 (Win32 错误码 {status}): {}",
            path.display()
        )));
    }
    struct SdGuard(*mut c_void);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }
    let _guard = SdGuard(sd);

    if dacl.is_null() {
        return Err(IpcError::storage(format!(
            "拒绝在无 DACL（默认全局完全控制）路径启动 mail-bridge: {}",
            path.display()
        )));
    }

    let mut world_sid = [0u8; 68];
    let mut world_len = world_sid.len() as u32;
    let mut users_sid = [0u8; 68];
    let mut users_len = users_sid.len() as u32;
    let world_ok = unsafe {
        CreateWellKnownSid(
            WIN_WORLD_SID,
            ptr::null(),
            world_sid.as_mut_ptr() as *mut c_void,
            &mut world_len,
        ) != 0
    };
    let users_ok = unsafe {
        CreateWellKnownSid(
            WIN_BUILTIN_USERS_SID,
            ptr::null(),
            users_sid.as_mut_ptr() as *mut c_void,
            &mut users_len,
        ) != 0
    };

    let mut info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    } == 0
    {
        return Err(IpcError::storage("读取 DACL ACE 数量失败"));
    }

    for idx in 0..info.ace_count {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        let header = unsafe { &*(ace_ptr as *const AceHeader) };
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE {
            continue;
        }
        let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
        if !mask_grants_write(ace.mask) {
            continue;
        }
        let sid_ptr = &ace.sid_start as *const u32 as *const c_void;
        let is_world = world_ok && unsafe { EqualSid(sid_ptr, world_sid.as_ptr() as *const _) != 0 };
        let is_users = users_ok && unsafe { EqualSid(sid_ptr, users_sid.as_ptr() as *const _) != 0 };
        if is_world || is_users {
            return Err(IpcError::storage(format!(
                "拒绝启动全局可写/普通用户可写 DACL 路径下的 mail-bridge: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_reparse_or_symlink(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .map(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
    }
}

/// 拒绝临时目录、公共可写目录、盘符根目录与重解析点安装目录。
fn validate_install_dir(dir: &std::path::Path) -> Result<(), IpcError> {
    if dir.parent().is_none() {
        return Err(IpcError::storage(
            "拒绝从盘符根目录启动 mail-bridge（安装目录不可信）",
        ));
    }
    if is_reparse_or_symlink(dir) {
        return Err(IpcError::storage(
            "拒绝从重解析点/符号链接目录启动 mail-bridge",
        ));
    }
    let normalized = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    #[cfg(windows)]
    {
        let temp = std::env::temp_dir();
        let temp = temp
            .canonicalize()
            .unwrap_or(temp)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let forbidden = [
            temp,
            "c:\\windows\\temp".to_string(),
            "c:\\users\\public".to_string(),
            "c:\\programdata\\temp".to_string(),
        ];
        if forbidden.iter().any(|prefix| {
            !prefix.is_empty()
                && (normalized == *prefix
                    || normalized.starts_with(&format!("{prefix}\\")))
        }) || normalized.contains("\\appdata\\local\\temp\\")
        {
            return Err(IpcError::storage(
                "拒绝从临时/全局可写目录启动 mail-bridge",
            ));
        }
        validate_windows_dacl(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(dir) {
            if meta.permissions().mode() & 0o002 != 0 {
                return Err(IpcError::storage(
                    "拒绝从全局可写目录启动 mail-bridge",
                ));
            }
        }
    }
    Ok(())
}

/// 严格定位当前可执行文件同目录下的侧车，禁止 `PATH` 搜索或父目录逃逸。
pub fn resolve_bridge_executable() -> Result<PathBuf, IpcError> {
    let current = std::env::current_exe()
        .map_err(|err| IpcError::storage(format!("读取 current_exe 失败: {err}")))?;
    let raw_parent = current
        .parent()
        .ok_or_else(|| IpcError::storage("current_exe 没有父目录"))?;
    validate_install_dir(raw_parent)?;
    let parent = raw_parent
        .canonicalize()
        .map_err(|err| IpcError::storage(format!("规范化可执行文件目录失败: {err}")))?;
    validate_install_dir(&parent)?;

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
        if is_reparse_or_symlink(&candidate) {
            return Err(IpcError::storage(format!(
                "拒绝启动重解析点/符号链接 sidecar: {}",
                candidate.display()
            )));
        }
        if candidate.is_file() {
            let canonical = candidate
                .canonicalize()
                .map_err(|err| IpcError::storage(format!("规范化 sidecar 路径失败: {err}")))?;
            if canonical.parent() == Some(parent.as_path()) {
                #[cfg(windows)]
                validate_windows_dacl(&canonical)?;
                return Ok(canonical);
            }
            return Err(IpcError::storage(format!(
                "sidecar 真实路径逃逸安装目录: {}",
                canonical.display()
            )));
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
    Win32 {
        process: isize,
        job: isize,
        thread: isize,
    },
    #[cfg(not(windows))]
    Std(std::process::Child),
    #[cfg(test)]
    TestChild(std::process::Child),
}

impl RawProcess {
    fn resume(&mut self) -> Result<(), IpcError> {
        match self {
            #[cfg(windows)]
            RawProcess::Win32 { thread, .. } => unsafe {
                if *thread == 0 {
                    return Ok(());
                }
                if win32::resume_thread(*thread as win32::Handle) == u32::MAX {
                    return Err(IpcError::storage(format!(
                        "ResumeThread 失败（Win32 错误码 {}）",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                    )));
                }
                win32::CloseHandle(*thread as win32::Handle);
                *thread = 0;
                Ok(())
            },
            #[cfg(not(windows))]
            RawProcess::Std(_) => Ok(()),
            #[cfg(test)]
            RawProcess::TestChild(_) => Ok(()),
        }
    }

    fn terminate_and_wait(&mut self) {
        match self {
            #[cfg(windows)]
            RawProcess::Win32 {
                process,
                job,
                thread,
            } => unsafe {
                if *thread != 0 {
                    win32::CloseHandle(*thread as win32::Handle);
                    *thread = 0;
                }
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

    /// 仅 Windows 需要：注册进 `active_sidecars` 后再恢复挂起的主线程。
    pub fn resume(&self) -> Result<(), IpcError> {
        let mut guard = self
            .process
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_mut() {
            Some(process) => process.resume(),
            None => Err(IpcError::storage("mail-bridge 句柄已终止，无法恢复")),
        }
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
                RawProcess::Win32 {
                    process,
                    job,
                    thread,
                } => unsafe {
                    if *thread != 0 {
                        win32::CloseHandle(*thread as win32::Handle);
                        *thread = 0;
                    }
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

/// 启动并登记侧车。
///
/// Windows 严格顺序：`CREATE_SUSPENDED` → Job Object (`KILL_ON_JOB_CLOSE`) →
/// 调用方 `register` 写入 `active_sidecars` → `ResumeThread`。任一步失败立即
/// `TerminateProcess` 并清理句柄，杜绝“已启动但尚未登记”的漏杀空窗。
pub fn spawn_supervised<F>(
    register: F,
) -> Result<(Arc<ActiveBridge>, BridgeIo), IpcError>
where
    F: FnOnce(Arc<ActiveBridge>) -> Result<(), Arc<ActiveBridge>>,
{
    let executable = resolve_bridge_executable()?;
    #[cfg(windows)]
    {
        let (process, io) = win32::spawn(&executable)?;
        let bridge = Arc::new(ActiveBridge {
            id: NEXT_BRIDGE_ID.fetch_add(1, Ordering::SeqCst),
            process: Mutex::new(Some(process)),
        });
        if let Err(rejected) = register(bridge.clone()) {
            rejected.terminate_and_wait();
            return Err(IpcError::crypto_locked(
                "侧车注册时会话已锁定，已立即终止 mail-bridge",
            ));
        }
        if let Err(err) = bridge.resume() {
            bridge.terminate_and_wait();
            return Err(err);
        }
        Ok((bridge, io))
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
        let bridge = Arc::new(ActiveBridge {
            id: NEXT_BRIDGE_ID.fetch_add(1, Ordering::SeqCst),
            process: Mutex::new(Some(RawProcess::Std(child))),
        });
        if let Err(rejected) = register(bridge.clone()) {
            rejected.terminate_and_wait();
            return Err(IpcError::crypto_locked(
                "侧车注册时会话已锁定，已立即终止 mail-bridge",
            ));
        }
        Ok((
            bridge,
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

            // 关键顺序由调用方完成：CREATE_SUSPENDED + Job 绑定后先登记注册表，
            // 再由 ActiveBridge::resume() 恢复主线程，彻底消除登记漏杀空窗。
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
                    thread: info.h_thread as isize,
                },
                BridgeIo {
                    stdin: Box::new(stdin),
                    stdout: std::io::BufReader::new(Box::new(stdout)),
                },
            ))
        }
    }

    pub fn resume_thread(thread: Handle) -> u32 {
        unsafe { ResumeThread(thread) }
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
    fn temp_or_public_install_dirs_are_rejected() {
        assert!(validate_install_dir(&std::env::temp_dir()).is_err());
        assert!(validate_install_dir(std::path::Path::new("C:\\")).is_err());
        let current = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(validate_install_dir(&current).is_ok());
        #[cfg(windows)]
        {
            assert!(validate_windows_dacl(&current).is_ok());
            assert!(mask_grants_write(0x0002));
            assert!(mask_grants_write(0x4000_0000));
            assert!(!mask_grants_write(0x0012_00A9));
        }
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
