//! 主进程侧 `mail-bridge` 侧车协议、受监督进程与 Win32 Job Object 生命周期。
//!
//! 安全边界：
//! * 可执行文件只允许位于 `current_exe()` 同目录（canonicalized），绝不搜索 `PATH`；
//! * Windows 以 `CREATE_SUSPENDED` 创建，先绑定 Job Object（KILL_ON_JOB_CLOSE）再 `ResumeThread`；
//! * 活动子进程注册进 `VaultRuntime`，锁屏时由 `lock()` 在状态锁外终止并 wait 到 0。

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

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

impl ProxyEndpointFrame {
    fn to_body(&self) -> serde_json::Value {
        let mut body = serde_json::json!({"host": self.host, "port": self.port});
        if let Some(username) = self.username.as_deref() {
            body["username"] = serde_json::Value::String(username.to_string());
        }
        if let Some(password) = self.password.as_deref() {
            body["password"] = serde_json::Value::String(password.to_string());
        }
        body
    }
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

impl Drop for ProxyEndpointFrame {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

impl ZeroizeOnDrop for ProxyEndpointFrame {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAuthMode {
    Password,
    Xoauth2,
}

/// Outbound IMAP sync frame. Credentials exist only in process memory and the
/// anonymous pipe; `Drop` zeroizes the owned strings.
#[derive(Clone, PartialEq, Eq)]
pub struct SyncChannelFrame {
    pub channel_id: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: BridgeTlsMode,
    pub username: String,
    pub password: Option<String>,
    pub access_token: Option<String>,
    pub auth_mode: MailAuthMode,
    pub proxy: Option<ProxyEndpointFrame>,
    pub folder: String,
    pub uidvalidity: Option<u32>,
    pub last_uid: u32,
    pub max_messages: u32,
    pub is_proton_bridge: bool,
    pub timeout_ms: u64,
}

impl SyncChannelFrame {
    pub fn to_body(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "channel_id": self.channel_id,
            "host": self.host,
            "port": self.port,
            "tls_mode": self.tls_mode,
            "username": self.username,
            "auth_mode": self.auth_mode,
            "folder": self.folder,
            "last_uid": self.last_uid,
            "max_messages": self.max_messages,
            "is_proton_bridge": self.is_proton_bridge,
            "timeout_ms": self.timeout_ms,
        });
        if let Some(password) = self.password.as_deref() {
            body["password"] = serde_json::Value::String(password.to_string());
        }
        if let Some(access_token) = self.access_token.as_deref() {
            body["access_token"] = serde_json::Value::String(access_token.to_string());
        }
        if let Some(uidvalidity) = self.uidvalidity {
            body["uidvalidity"] = serde_json::Value::Number(uidvalidity.into());
        }
        if let Some(proxy) = self.proxy.as_ref() {
            body["proxy"] = proxy.to_body();
        }
        body
    }
}

impl std::fmt::Debug for SyncChannelFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncChannelFrame")
            .field("channel_id", &self.channel_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &"<redacted>")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("auth_mode", &self.auth_mode)
            .field("proxy", &self.proxy)
            .field("folder", &self.folder)
            .field("uidvalidity", &self.uidvalidity)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("is_proton_bridge", &self.is_proton_bridge)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl Drop for SyncChannelFrame {
    fn drop(&mut self) {
        self.password.zeroize();
        self.access_token.zeroize();
        if let Some(proxy) = self.proxy.as_mut() {
            if let Some(username) = proxy.username.as_mut() {
                username.zeroize();
            }
            if let Some(password) = proxy.password.as_mut() {
                password.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for SyncChannelFrame {}

/// Framed NDJSON envelope shared with the sidecar.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeFrame {
    pub frame_version: u32,
    pub req_id: u64,
    pub seq: u32,
    pub is_final: bool,
    pub op: String,
    #[serde(flatten)]
    pub body: serde_json::Map<String, serde_json::Value>,
}

impl std::fmt::Debug for BridgeFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut keys: Vec<&str> = self.body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        f.debug_struct("BridgeFrame")
            .field("frame_version", &self.frame_version)
            .field("req_id", &self.req_id)
            .field("seq", &self.seq)
            .field("is_final", &self.is_final)
            .field("op", &self.op)
            .field("body_keys", &keys)
            .finish()
    }
}

impl BridgeFrame {
    pub fn request(req_id: u64, op: &str, body: serde_json::Value) -> Result<Self, IpcError> {
        let body = body.as_object().cloned().ok_or_else(|| {
            IpcError::storage("sidecar 请求 body 必须是 JSON 对象")
        })?;
        Ok(Self {
            frame_version: crate::ipc::BRIDGE_FRAME_VERSION,
            req_id,
            seq: 0,
            is_final: true,
            op: op.to_string(),
            body,
        })
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.body.get(key).and_then(serde_json::Value::as_str)
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.body.get(key).and_then(serde_json::Value::as_u64)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.body.get(key).and_then(serde_json::Value::as_bool)
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BridgeFetchedMessage {
    pub uid: u32,
    pub raw_eml: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeSyncOutcome {
    pub uidvalidity: u32,
    pub uidvalidity_reset: bool,
    pub messages: Vec<BridgeFetchedMessage>,
    pub skipped_count: u32,
}

#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct OAuthTokenOutcome {
    pub access_token: zeroize::Zeroizing<String>,
    pub refresh_token: Option<zeroize::Zeroizing<String>>,
    pub expires_in: Option<u64>,
    pub token_type: Option<String>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteImageSuccess {
    pub slot_index: u32,
    pub mime: String,
    pub data_uri: String,
    pub width: u32,
    pub height: u32,
    pub byte_len: u64,
    pub total_frame_pixels: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteImageFailure {
    pub slot_index: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoteImagesOutcome {
    pub images: Vec<RemoteImageSuccess>,
    pub failed_slots: Vec<RemoteImageFailure>,
    pub total_bytes: u64,
    pub total_frame_pixels: u64,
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
pub(crate) fn validate_windows_dacl(path: &std::path::Path) -> Result<(), IpcError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const WIN_CREATOR_OWNER_SID: u32 = 3;
    const WIN_AUTHENTICATED_USER_SID: u32 = 17;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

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

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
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
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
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
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    let dacl_blocked_err = |msg: String| IpcError {
        code: crate::ipc::IpcErrorCode::Storage,
        message: msg,
        detail: Some("sidecar_dacl_blocked".to_string()),
    };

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
        return Err(dacl_blocked_err(format!(
            "安装目录或侧车组件权限读取受限，请将程序安装至 Program Files 或当前用户专属目录（{}）",
            path.display()
        )));
    }
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }
    let _sd_guard = LocalGuard(sd);

    if dacl.is_null() {
        return Err(dacl_blocked_err(format!(
            "安装目录缺少访问控制列表（默认全局可写），出于安全原因已阻止启动侧车: {}",
            path.display()
        )));
    }

    // 收集受信任写权限主体白名单：{当前用户 SID, BUILTIN\Administrators, SYSTEM, TrustedInstaller, CREATOR OWNER}
    let mut current_user_buf: Vec<u8> = Vec::new();
    let mut current_user_sid: *const c_void = ptr::null();
    {
        let mut token: *mut c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0
            && !token.is_null()
        {
            let mut needed: u32 = 0;
            unsafe {
                GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            }
            if needed > 0 {
                current_user_buf.resize(needed as usize, 0);
                if unsafe {
                    GetTokenInformation(
                        token,
                        TOKEN_USER_CLASS,
                        current_user_buf.as_mut_ptr() as *mut c_void,
                        needed,
                        &mut needed,
                    )
                } != 0
                {
                    let tu = unsafe { &*(current_user_buf.as_ptr() as *const TokenUser) };
                    current_user_sid = tu.user.sid as *const c_void;
                }
            }
            unsafe { CloseHandle(token) };
        }
    }

    let mut admin_sid = [0u8; 68];
    let mut admin_len = admin_sid.len() as u32;
    let admin_ok = unsafe {
        CreateWellKnownSid(
            WIN_BUILTIN_ADMINISTRATORS_SID,
            ptr::null(),
            admin_sid.as_mut_ptr() as *mut c_void,
            &mut admin_len,
        ) != 0
    };

    let mut system_sid = [0u8; 68];
    let mut system_len = system_sid.len() as u32;
    let system_ok = unsafe {
        CreateWellKnownSid(
            WIN_LOCAL_SYSTEM_SID,
            ptr::null(),
            system_sid.as_mut_ptr() as *mut c_void,
            &mut system_len,
        ) != 0
    };

    let mut creator_sid = [0u8; 68];
    let mut creator_len = creator_sid.len() as u32;
    let creator_ok = unsafe {
        CreateWellKnownSid(
            WIN_CREATOR_OWNER_SID,
            ptr::null(),
            creator_sid.as_mut_ptr() as *mut c_void,
            &mut creator_len,
        ) != 0
    };

    let mut auth_users_sid = [0u8; 68];
    let mut auth_users_len = auth_users_sid.len() as u32;
    let auth_users_ok = unsafe {
        CreateWellKnownSid(
            WIN_AUTHENTICATED_USER_SID,
            ptr::null(),
            auth_users_sid.as_mut_ptr() as *mut c_void,
            &mut auth_users_len,
        ) != 0
    };
    // Windows 次级数据盘（如 D:\）的 NTFS 根目录默认继承 `Authenticated Users: Modify`；
    // 系统盘（%SystemDrive%，通常为 C:\）上严格拒绝 `Authenticated Users` 写权限，非系统盘仅放行该继承项并仍拒绝 Everyone / BUILTIN\Users / 其它用户 SID。
    let on_system_drive = {
        let sys_drive = std::env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".to_string())
            .to_ascii_lowercase();
        let norm = strip_windows_verbatim_prefix(&path.to_string_lossy()).to_ascii_lowercase();
        norm.starts_with(&sys_drive)
    };

    // NT SERVICE\TrustedInstaller (Program Files / Windows 安装包标准所有者)
    let ti_str: Vec<u16> = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut ti_sid: *mut c_void = ptr::null_mut();
    let ti_ok = unsafe { ConvertStringSidToSidW(ti_str.as_ptr(), &mut ti_sid) != 0 && !ti_sid.is_null() };
    let _ti_guard = LocalGuard(ti_sid);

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
        return Err(dacl_blocked_err("读取安装目录 DACL 访问项数量失败".to_string()));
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
        let is_current_user =
            !current_user_sid.is_null() && unsafe { EqualSid(sid_ptr, current_user_sid) != 0 };
        let is_admin =
            admin_ok && unsafe { EqualSid(sid_ptr, admin_sid.as_ptr() as *const _) != 0 };
        let is_system =
            system_ok && unsafe { EqualSid(sid_ptr, system_sid.as_ptr() as *const _) != 0 };
        let is_creator =
            creator_ok && unsafe { EqualSid(sid_ptr, creator_sid.as_ptr() as *const _) != 0 };
        let is_ti = ti_ok && unsafe { EqualSid(sid_ptr, ti_sid as *const _) != 0 };
        let is_auth_users_on_data_drive = !on_system_drive
            && auth_users_ok
            && unsafe { EqualSid(sid_ptr, auth_users_sid.as_ptr() as *const _) != 0 };

        if !(is_current_user
            || is_admin
            || is_system
            || is_creator
            || is_ti
            || is_auth_users_on_data_drive)
        {
            return Err(dacl_blocked_err(format!(
                "安装目录权限受限：检测到非受信任用户/用户组写权限（拒绝在共享或全局可写目录启动侧车: {}）",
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
    Err(IpcError {
        code: crate::ipc::IpcErrorCode::NotFound,
        message: format!(
            "未在 {} 同目录找到 mail-bridge 侧车组件（可能被安全软件误删或安装不完整，已拒绝 PATH 搜索）",
            strip_windows_verbatim_prefix(&parent.to_string_lossy())
        ),
        detail: Some("sidecar_missing".to_string()),
    })
}

/// 去除 Windows `canonicalize()` 附带的 `\\?\` 扩展路径前缀，避免外部 MCP 客户端解析失败。
pub fn strip_windows_verbatim_prefix(raw: &str) -> String {
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    raw.to_string()
}

/// 在给定目录内校验指定侧车二进制（同目录、非重解析点、Windows DACL 受信任白名单）。
pub fn resolve_named_sidecar_in_dir(
    dir: &std::path::Path,
    base_name: &str,
) -> Result<PathBuf, IpcError> {
    validate_install_dir(dir)?;
    let parent = dir
        .canonicalize()
        .map_err(|err| IpcError::storage(format!("规范化可执行文件目录失败: {err}")))?;
    validate_install_dir(&parent)?;

    let mut names = Vec::new();
    let plain = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };
    names.push(plain);
    let triple = option_env!("TAURI_ENV_TARGET_TRIPLE")
        .map(str::to_string)
        .or_else(|| std::env::var("TAURI_ENV_TARGET_TRIPLE").ok());
    if let Some(triple) = triple {
        let trimmed = triple.trim();
        if !trimmed.is_empty() {
            let suffixed = if cfg!(windows) {
                format!("{base_name}-{trimmed}.exe")
            } else {
                format!("{base_name}-{trimmed}")
            };
            if !names.contains(&suffixed) {
                names.push(suffixed);
            }
        }
    }

    for name in names {
        let candidate = parent.join(&name);
        if is_reparse_or_symlink(&candidate) {
            return Err(IpcError {
                code: crate::ipc::IpcErrorCode::Storage,
                message: format!("拒绝启动符号链接/重解析点侧车: {}", candidate.display()),
                detail: Some("sidecar_dacl_blocked".to_string()),
            });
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
            return Err(IpcError {
                code: crate::ipc::IpcErrorCode::Storage,
                message: format!("侧车真实路径逃逸安装目录: {}", canonical.display()),
                detail: Some("sidecar_dacl_blocked".to_string()),
            });
        }
    }
    Err(IpcError {
        code: crate::ipc::IpcErrorCode::NotFound,
        message: format!(
            "未在 {} 同目录找到 {base_name} 侧车组件（可能被安全软件误删或安装不完整）",
            strip_windows_verbatim_prefix(&parent.to_string_lossy())
        ),
        detail: Some("sidecar_missing".to_string()),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarHealthEntryDto {
    pub name: String,
    /// `sidecar_ready` | `sidecar_missing` | `sidecar_dacl_blocked`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarIntegrityDto {
    pub all_ready: bool,
    pub install_dir: String,
    pub mail_bridge: SidecarHealthEntryDto,
    pub mcp_bridge: SidecarHealthEntryDto,
}

fn classify_sidecar_result(name: &str, res: Result<PathBuf, IpcError>) -> SidecarHealthEntryDto {
    match res {
        Ok(p) => SidecarHealthEntryDto {
            name: name.to_string(),
            status: "sidecar_ready".to_string(),
            path: Some(strip_windows_verbatim_prefix(&p.to_string_lossy())),
            message: None,
        },
        Err(err) => {
            let status = match err.detail.as_deref() {
                Some("sidecar_missing") => "sidecar_missing",
                Some("sidecar_dacl_blocked") => "sidecar_dacl_blocked",
                _ if err.code == crate::ipc::IpcErrorCode::NotFound => "sidecar_missing",
                _ => "sidecar_dacl_blocked",
            };
            SidecarHealthEntryDto {
                name: name.to_string(),
                status: status.to_string(),
                path: None,
                message: Some(err.message),
            }
        }
    }
}

/// PRD-V1-DAY1-BE 支撑 1：在指定安装目录探测 `mail-bridge` 与 `anchor-mcp-bridge` 完整性与权限。
pub fn probe_sidecar_integrity_in_dir(dir: &std::path::Path) -> SidecarIntegrityDto {
    let mail = classify_sidecar_result("mail-bridge", resolve_named_sidecar_in_dir(dir, "mail-bridge"));
    let mcp = classify_sidecar_result(
        "anchor-mcp-bridge",
        resolve_named_sidecar_in_dir(dir, "anchor-mcp-bridge"),
    );
    let all_ready = mail.status == "sidecar_ready" && mcp.status == "sidecar_ready";
    SidecarIntegrityDto {
        all_ready,
        install_dir: strip_windows_verbatim_prefix(&dir.to_string_lossy()),
        mail_bridge: mail,
        mcp_bridge: mcp,
    }
}

/// 探测当前进程安装目录的随包侧车完整性（锁定态亦可直接调用）。
pub fn probe_sidecar_integrity() -> SidecarIntegrityDto {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    probe_sidecar_integrity_in_dir(&dir)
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
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct OAuthTokenFrame {
    pub provider: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub client_secret: Option<zeroize::Zeroizing<String>>,
    pub redirect_uri: String,
    pub code: Option<zeroize::Zeroizing<String>>,
    pub code_verifier: Option<zeroize::Zeroizing<String>>,
    pub refresh_token: Option<zeroize::Zeroizing<String>>,
    pub grant_type: String,
    pub proxy: ProxyEndpointFrame,
    pub timeout_ms: u64,
}

impl OAuthTokenFrame {
    pub fn to_body(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "provider": self.provider,
            "token_endpoint": self.token_endpoint,
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "grant_type": self.grant_type,
            "proxy": self.proxy.to_body(),
            "timeout_ms": self.timeout_ms,
        });
        if let Some(secret) = self.client_secret.as_ref() {
            body["client_secret"] = serde_json::Value::String(secret.to_string());
        }
        if let Some(code) = self.code.as_ref() {
            body["code"] = serde_json::Value::String(code.to_string());
        }
        if let Some(verifier) = self.code_verifier.as_ref() {
            body["code_verifier"] = serde_json::Value::String(verifier.to_string());
        }
        if let Some(refresh) = self.refresh_token.as_ref() {
            body["refresh_token"] = serde_json::Value::String(refresh.to_string());
        }
        body
    }
}

impl std::fmt::Debug for OAuthTokenFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenFrame")
            .field("provider", &self.provider)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("grant_type", &self.grant_type)
            .field("proxy", &self.proxy)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct WorkerSyncFrame {
    pub channel_id: String,
    pub endpoint_url: String,
    pub bearer_token: zeroize::Zeroizing<String>,
    pub proxy: ProxyEndpointFrame,
    pub last_uid: u32,
    pub max_messages: u32,
    pub timeout_ms: u64,
}

impl WorkerSyncFrame {
    pub fn to_body(&self) -> serde_json::Value {
        serde_json::json!({
            "channel_id": self.channel_id,
            "endpoint_url": self.endpoint_url,
            "bearer_token": self.bearer_token.to_string(),
            "proxy": self.proxy.to_body(),
            "last_uid": self.last_uid,
            "max_messages": self.max_messages,
            "timeout_ms": self.timeout_ms,
        })
    }
}

impl std::fmt::Debug for WorkerSyncFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSyncFrame")
            .field("channel_id", &self.channel_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("bearer_token", &"<redacted>")
            .field("proxy", &self.proxy)
            .field("last_uid", &self.last_uid)
            .field("max_messages", &self.max_messages)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RemoteImagesFrame {
    pub slots: Vec<(u32, String)>,
    pub proxy: ProxyEndpointFrame,
    pub timeout_ms: u64,
}

impl RemoteImagesFrame {
    pub fn to_body(&self) -> serde_json::Value {
        let slots: Vec<serde_json::Value> = self
            .slots
            .iter()
            .map(|(slot_index, url)| {
                serde_json::json!({"slot_index": slot_index, "url": url})
            })
            .collect();
        serde_json::json!({
            "slots": slots,
            "proxy": self.proxy.to_body(),
            "timeout_ms": self.timeout_ms,
        })
    }
}

impl std::fmt::Debug for RemoteImagesFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteImagesFrame")
            .field("slot_count", &self.slots.len())
            .field("proxy", &self.proxy)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

fn frame_deadline(timeout_ms: u64, margin_ms: u64) -> std::time::Instant {
    std::time::Instant::now()
        + std::time::Duration::from_millis(timeout_ms.saturating_add(margin_ms).max(1))
}

/// 有界序列化缓冲：在写入越过 4 MiB 上限的第一个字节处立即失败，
/// 绝不先 `to_string` / `to_vec` 全量分配再判长。
#[derive(Zeroize, ZeroizeOnDrop)]
struct BoundedVecWriter {
    buf: Vec<u8>,
    #[zeroize(skip)]
    limit: usize,
    #[zeroize(skip)]
    overflowed: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            overflowed: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        let next = match self.buf.len().checked_add(chunk.len()) {
            Some(next) => next,
            None => {
                self.overflowed = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "frame_too_large: length overflow",
                ));
            }
        };
        if next > self.limit {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("frame_too_large: {next} > {}", self.limit),
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_frame(frame: &BridgeFrame) -> Result<BoundedVecWriter, IpcError> {
    let mut writer = BoundedVecWriter::new(crate::ipc::BRIDGE_MAX_FRAME_BYTES);
    if let Err(err) = serde_json::to_writer(&mut writer, frame) {
        if writer.overflowed {
            return Err(IpcError::storage("sidecar 请求帧超过 4 MiB 上限"));
        }
        return Err(IpcError::storage(format!(
            "sidecar 协议序列化失败: {err}"
        )));
    }
    Ok(writer)
}

fn spawn_frame_reader(
    mut stdout: BufReader<Box<dyn Read + Send>>,
) -> std::sync::mpsc::Receiver<Result<BridgeFrame, IpcError>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let mut line: Vec<u8> = Vec::with_capacity(8 * 1024);
            let read_result = loop {
                match stdout.fill_buf() {
                    Ok(available) if available.is_empty() => {
                        break Err(IpcError::storage("sidecar 提前关闭 stdout"));
                    }
                    Ok(available) => {
                        if let Some(position) =
                            available.iter().position(|byte| *byte == b'\n')
                        {
                            let take = position + 1;
                            if line.len() + take > crate::ipc::BRIDGE_MAX_FRAME_BYTES {
                                break Err(IpcError::storage(
                                    "sidecar 协议帧超过 4 MiB 上限",
                                ));
                            }
                            line.extend_from_slice(&available[..take]);
                            stdout.consume(take);
                            break Ok(());
                        }
                        if line.len() + available.len()
                            > crate::ipc::BRIDGE_MAX_FRAME_BYTES
                        {
                            break Err(IpcError::storage(
                                "sidecar 协议帧超过 4 MiB 上限",
                            ));
                        }
                        let consumed = available.len();
                        line.extend_from_slice(available);
                        stdout.consume(consumed);
                    }
                    Err(err) => {
                        break Err(IpcError::storage(format!(
                            "读取 sidecar 失败: {err}"
                        )))
                    }
                }
            };
            if let Err(err) = read_result {
                let _ = sender.send(Err(err));
                return;
            }
            let frame = serde_json::from_slice::<BridgeFrame>(&line)
                .map_err(|err| IpcError::storage(format!("sidecar 协议帧无法解析: {err}")))
                .and_then(|frame| {
                    if frame.frame_version != crate::ipc::BRIDGE_FRAME_VERSION {
                        return Err(IpcError::storage(format!(
                            "sidecar frame_version 必须为 {}",
                            crate::ipc::BRIDGE_FRAME_VERSION
                        )));
                    }
                    Ok(frame)
                });
            if sender.send(frame).is_err() {
                return;
            }
        }
    });
    receiver
}

pub struct BridgeIo {
    stdin: Box<dyn Write + Send>,
    receiver: std::sync::mpsc::Receiver<Result<BridgeFrame, IpcError>>,
    next_req_id: u64,
    bridge: Option<Arc<ActiveBridge>>,
}

impl BridgeIo {
    pub fn new(
        stdin: Box<dyn Write + Send>,
        stdout: BufReader<Box<dyn Read + Send>>,
    ) -> Self {
        Self {
            stdin,
            receiver: spawn_frame_reader(stdout),
            next_req_id: 1,
            bridge: None,
        }
    }

    /// 绑定监督句柄：stdin 写阻塞超过截止时间时由看门狗终止并回收侧车。
    pub fn attach_bridge(&mut self, bridge: Arc<ActiveBridge>) {
        self.bridge = Some(bridge);
    }

    pub fn with_bridge(mut self, bridge: Arc<ActiveBridge>) -> Self {
        self.attach_bridge(bridge);
        self
    }

    fn send_request(
        &mut self,
        op: &str,
        body: serde_json::Value,
        deadline: std::time::Instant,
    ) -> Result<u64, IpcError> {
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);
        let frame = BridgeFrame::request(req_id, op, body)?;
        let mut encoded = serialize_frame(&frame)?;
        if std::time::Instant::now() >= deadline {
            encoded.zeroize();
            return Err(IpcError::storage(
                "mail-bridge 请求写入超过截止时间，已拒绝发送",
            ));
        }
        let timed_out = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let watchdog = self.bridge.clone().map(|bridge| {
            let timed_out = Arc::clone(&timed_out);
            std::thread::spawn(move || {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if done_rx.recv_timeout(remaining).is_err() {
                    timed_out.store(true, Ordering::SeqCst);
                    bridge.terminate_and_wait();
                }
            })
        });
        let result = self
            .stdin
            .write_all(&encoded.buf)
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|err| IpcError::storage(format!("写入 sidecar 失败: {err}")));
        let _ = done_tx.send(());
        if let Some(watchdog) = watchdog {
            let _ = watchdog.join();
        }
        encoded.zeroize();
        if timed_out.load(Ordering::SeqCst) {
            return Err(IpcError::storage(
                "mail-bridge 请求写入超过截止时间（侧车未读取 stdin），已终止侧车",
            ));
        }
        result?;
        Ok(req_id)
    }

    fn receive(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> Result<BridgeFrame, IpcError> {
        let received = match deadline {
            Some(deadline) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(IpcError::storage("mail-bridge 响应超过截止时间"));
                }
                self.receiver
                    .recv_timeout(deadline.saturating_duration_since(now))
                    .map_err(|_| IpcError::storage("mail-bridge 响应超时或通道中断"))
            }
            None => self
                .receiver
                .recv()
                .map_err(|_| IpcError::storage("mail-bridge 输出通道已关闭")),
        }?;
        let frame = received?;
        if frame.frame_version != crate::ipc::BRIDGE_FRAME_VERSION {
            return Err(IpcError::storage(
                "mail-bridge 返回了不支持的 frame_version",
            ));
        }
        Ok(frame)
    }

    fn read_checked(
        &mut self,
        req_id: u64,
        expected_seq: u32,
        deadline: Option<std::time::Instant>,
    ) -> Result<BridgeFrame, IpcError> {
        let frame = self.receive(deadline)?;
        if frame.req_id != req_id {
            return Err(IpcError::storage(format!(
                "mail-bridge req_id 不匹配（期望 {req_id}，实际 {}）",
                frame.req_id
            )));
        }
        if frame.seq != expected_seq {
            return Err(IpcError::storage(format!(
                "mail-bridge seq 不连续（期望 {expected_seq}，实际 {}）",
                frame.seq
            )));
        }
        if frame.op == "error" {
            let code = frame.get_str("code").unwrap_or("unknown").to_string();
            let message = frame.get_str("message").unwrap_or("未知错误").to_string();
            return Err(IpcError::storage(format!(
                "mail-bridge 失败 [{code}]: {message}"
            )));
        }
        Ok(frame)
    }

    pub fn handshake(&mut self) -> Result<(), IpcError> {
        let deadline = frame_deadline(10_000, 2_000);
        let req_id = self.send_request(
            "handshake",
            serde_json::json!({"protocol_version": BRIDGE_PROTOCOL_VERSION}),
            deadline,
        )?;
        let response = self.read_checked(req_id, 0, Some(deadline))?;
        if !response.is_final {
            return Err(IpcError::storage("mail-bridge 握手返回非终止帧"));
        }
        if response.op != "handshake_ack" {
            return Err(IpcError::storage(format!(
                "mail-bridge 握手返回意外帧: {}",
                response.op
            )));
        }
        if response.get_bool("accepted") != Some(true) {
            return Err(IpcError::conflict("mail-bridge 拒绝当前协议版本"));
        }
        if response.get_str("protocol_version") != Some(BRIDGE_PROTOCOL_VERSION) {
            return Err(IpcError::storage("mail-bridge 协议版本回显不一致"));
        }
        Ok(())
    }

    pub fn sync(&mut self, frame: SyncChannelFrame) -> Result<BridgeSyncOutcome, IpcError> {
        let timeout_ms = frame.timeout_ms;
        let deadline = frame_deadline(timeout_ms, 10_000);
        let req_id = self.send_request("sync_channel", frame.to_body(), deadline)?;
        self.collect_stream(req_id, deadline)
    }

    pub fn worker_sync(
        &mut self,
        frame: WorkerSyncFrame,
    ) -> Result<BridgeSyncOutcome, IpcError> {
        let timeout_ms = frame.timeout_ms;
        let deadline = frame_deadline(timeout_ms, 10_000);
        let req_id = self.send_request("worker_sync", frame.to_body(), deadline)?;
        self.collect_stream(req_id, deadline)
    }

    fn collect_stream(
        &mut self,
        req_id: u64,
        deadline: std::time::Instant,
    ) -> Result<BridgeSyncOutcome, IpcError> {
        let mut messages: Vec<BridgeFetchedMessage> = Vec::new();
        let mut skipped_count = 0u32;
        let mut seq = 0u32;
        loop {
            let response = self.read_checked(req_id, seq, Some(deadline))?;
            match response.op.as_str() {
                "sync_message" => {
                    if response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 同步消息帧不得为 is_final",
                        ));
                    }
                    let uid = response
                        .get_u64("uid")
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or_else(|| IpcError::storage("mail-bridge 消息缺少合法 uid"))?;
                    let encoded = response
                        .get_str("raw_message_base64")
                        .ok_or_else(|| IpcError::storage("mail-bridge 消息缺少 EML"))?;
                    let raw_eml = base64_decode(encoded)?;
                    messages.push(BridgeFetchedMessage { uid, raw_eml });
                    seq = seq.saturating_add(1);
                }
                "sync_message_error" => {
                    if response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 单条消息错误帧不得为 is_final",
                        ));
                    }
                    skipped_count = skipped_count.saturating_add(1);
                    seq = seq.saturating_add(1);
                }
                "sync_completed" => {
                    if !response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 同步完成帧必须 is_final=true",
                        ));
                    }
                    let uidvalidity = response
                        .get_u64("uidvalidity")
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or_else(|| {
                            IpcError::storage("mail-bridge 同步完成缺少 uidvalidity")
                        })?;
                    let uidvalidity_reset =
                        response.get_bool("uidvalidity_reset").unwrap_or(false);
                    let fetched_count = response.get_u64("fetched_count").unwrap_or(0);
                    let skipped = response.get_u64("skipped_count").unwrap_or(0);
                    if fetched_count as usize != messages.len()
                        || skipped as u32 != skipped_count
                    {
                        return Err(IpcError::storage(format!(
                            "mail-bridge 报文数量不一致：声明 {fetched_count}+{skipped}，实际 {}+{}",
                            messages.len(),
                            skipped_count
                        )));
                    }
                    return Ok(BridgeSyncOutcome {
                        uidvalidity,
                        uidvalidity_reset,
                        messages,
                        skipped_count,
                    });
                }
                other => {
                    return Err(IpcError::storage(format!(
                        "mail-bridge 同步返回意外帧: {other}"
                    )))
                }
            }
        }
    }

    pub fn oauth_token(
        &mut self,
        frame: OAuthTokenFrame,
    ) -> Result<OAuthTokenOutcome, IpcError> {
        let timeout_ms = frame.timeout_ms;
        let deadline = frame_deadline(timeout_ms, 10_000);
        let req_id = self.send_request("oauth_token", frame.to_body(), deadline)?;
        let response = self.read_checked(req_id, 0, Some(deadline))?;
        if !response.is_final || response.op != "oauth_token" {
            return Err(IpcError::storage(format!(
                "mail-bridge OAuth 返回意外帧: {}",
                response.op
            )));
        }
        let access_token = response
            .get_str("access_token")
            .filter(|token| !token.is_empty())
            .ok_or_else(|| IpcError::storage("mail-bridge OAuth 响应缺少 access_token"))?;
        Ok(OAuthTokenOutcome {
            access_token: zeroize::Zeroizing::new(access_token.to_string()),
            refresh_token: response
                .get_str("refresh_token")
                .map(|value| zeroize::Zeroizing::new(value.to_string())),
            expires_in: response.get_u64("expires_in"),
            token_type: response.get_str("token_type").map(str::to_string),
            scope: response.get_str("scope").map(str::to_string),
        })
    }

    pub fn fetch_remote_images(
        &mut self,
        frame: RemoteImagesFrame,
    ) -> Result<RemoteImagesOutcome, IpcError> {
        let timeout_ms = frame.timeout_ms.min(30_000);
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(timeout_ms.max(1));
        let req_id = self.send_request("fetch_remote_images", frame.to_body(), deadline)?;
        let mut outcome = RemoteImagesOutcome::default();
        let mut seq = 0u32;
        loop {
            let response = self.read_checked(req_id, seq, Some(deadline))?;
            match response.op.as_str() {
                "remote_image" => {
                    if response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 远程图片帧不得为 is_final",
                        ));
                    }
                    let slot_index = response
                        .get_u64("slot_index")
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or_else(|| {
                            IpcError::storage("mail-bridge 远程图片缺少 slot_index")
                        })?;
                    let mime = response
                        .get_str("mime")
                        .ok_or_else(|| IpcError::storage("mail-bridge 远程图片缺少 mime"))?
                        .to_string();
                    let data_uri = response
                        .get_str("data_uri")
                        .ok_or_else(|| {
                            IpcError::storage("mail-bridge 远程图片缺少 data_uri")
                        })?
                        .to_string();
                    let width = response
                        .get_u64("width")
                        .and_then(|value| u32::try_from(value).ok())
                        .unwrap_or(0);
                    let height = response
                        .get_u64("height")
                        .and_then(|value| u32::try_from(value).ok())
                        .unwrap_or(0);
                    let byte_len = response.get_u64("byte_len").unwrap_or(0);
                    let total_frame_pixels =
                        response.get_u64("total_frame_pixels").unwrap_or(0);
                    outcome.images.push(RemoteImageSuccess {
                        slot_index,
                        mime,
                        data_uri,
                        width,
                        height,
                        byte_len,
                        total_frame_pixels,
                    });
                    seq = seq.saturating_add(1);
                }
                "remote_image_failure" => {
                    if response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 图片失败帧不得为 is_final",
                        ));
                    }
                    let slot_index = response
                        .get_u64("slot_index")
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or_else(|| {
                            IpcError::storage("mail-bridge 图片失败帧缺少 slot_index")
                        })?;
                    let reason = response
                        .get_str("reason")
                        .unwrap_or("image_fetch_failed")
                        .to_string();
                    outcome
                        .failed_slots
                        .push(RemoteImageFailure { slot_index, reason });
                    seq = seq.saturating_add(1);
                }
                "remote_images_completed" => {
                    if !response.is_final {
                        return Err(IpcError::storage(
                            "mail-bridge 图片完成帧必须 is_final=true",
                        ));
                    }
                    let fetched = response.get_u64("fetched_count").unwrap_or(0);
                    let failed = response.get_u64("failed_count").unwrap_or(0);
                    if fetched as usize != outcome.images.len()
                        || failed as usize != outcome.failed_slots.len()
                    {
                        return Err(IpcError::storage(
                            "mail-bridge 图片结果数量与完成帧不一致",
                        ));
                    }
                    outcome.total_bytes = response.get_u64("total_bytes").unwrap_or(0);
                    outcome.total_frame_pixels =
                        response.get_u64("total_frame_pixels").unwrap_or(0);
                    return Ok(outcome);
                }
                other => {
                    return Err(IpcError::storage(format!(
                        "mail-bridge 图片返回意外帧: {other}"
                    )))
                }
            }
        }
    }

    pub fn shutdown(&mut self) -> Result<(), IpcError> {
        let deadline = frame_deadline(5_000, 2_000);
        let req_id = self.send_request("shutdown", serde_json::json!({}), deadline)?;
        let response = self.read_checked(req_id, 0, Some(deadline))?;
        if !response.is_final || response.op != "shutdown_ack" {
            return Err(IpcError::storage(format!(
                "mail-bridge 关闭返回意外帧: {}",
                response.op
            )));
        }
        Ok(())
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
        Ok((bridge.clone(), io.with_bridge(bridge)))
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
            bridge.clone(),
            BridgeIo::new(Box::new(stdin), BufReader::new(Box::new(stdout)))
                .with_bridge(bridge),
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
                BridgeIo::new(
                    Box::new(stdin),
                    std::io::BufReader::new(Box::new(stdout)),
                ),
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

#[cfg(test)]
mod batch1_bridge_tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    fn io_with_script(script: &str) -> BridgeIo {
        BridgeIo::new(
            Box::new(Vec::<u8>::new()),
            BufReader::new(Box::new(Cursor::new(script.as_bytes().to_vec()))),
        )
    }

    fn frame_line(
        frame_version: u32,
        req_id: u64,
        seq: u32,
        is_final: bool,
        op: &str,
        body: serde_json::Value,
    ) -> String {
        let mut object = body.as_object().cloned().unwrap_or_default();
        object.insert("frame_version".into(), serde_json::json!(frame_version));
        object.insert("req_id".into(), serde_json::json!(req_id));
        object.insert("seq".into(), serde_json::json!(seq));
        object.insert("is_final".into(), serde_json::json!(is_final));
        object.insert("op".into(), serde_json::json!(op));
        serde_json::to_string(&object).unwrap() + "\n"
    }

    #[test]
    fn wrong_frame_version_is_rejected() {
        let mut io = io_with_script(&frame_line(
            2,
            1,
            0,
            true,
            "handshake_ack",
            serde_json::json!({"accepted": true}),
        ));
        assert!(io.receive(None).is_err());
    }

    #[test]
    fn req_id_and_seq_mismatch_are_rejected() {
        let mut io = io_with_script(&frame_line(
            1,
            9,
            0,
            true,
            "sync_completed",
            serde_json::json!({}),
        ));
        assert!(io.read_checked(1, 0, None).is_err());

        let mut io = io_with_script(&frame_line(
            1,
            1,
            4,
            false,
            "sync_message",
            serde_json::json!({}),
        ));
        assert!(io.read_checked(1, 0, None).is_err());
    }

    #[test]
    fn streaming_collects_messages_skips_and_final_summary() {
        let encoded = base64_encode(b"From: a@example.com\r\n\r\nhello");
        let mut script = String::new();
        script.push_str(&frame_line(
            1,
            7,
            0,
            false,
            "sync_message",
            serde_json::json!({"uid": 11, "uidvalidity": 5, "raw_message_base64": encoded}),
        ));
        script.push_str(&frame_line(
            1,
            7,
            1,
            false,
            "sync_message_error",
            serde_json::json!({"uid": 12, "reason": "message_exceeds_frame_limit"}),
        ));
        script.push_str(&frame_line(
            1,
            7,
            2,
            true,
            "sync_completed",
            serde_json::json!({
                "uidvalidity": 5,
                "uidvalidity_reset": false,
                "fetched_count": 1,
                "skipped_count": 1,
            }),
        ));
        let mut io = io_with_script(&script);
        let outcome = io
            .collect_stream(7, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(outcome.uidvalidity, 5);
        assert_eq!(outcome.messages.len(), 1);
        assert_eq!(outcome.messages[0].uid, 11);
        assert_eq!(outcome.messages[0].raw_eml, b"From: a@example.com\r\n\r\nhello");
        assert_eq!(outcome.skipped_count, 1);
    }

    #[test]
    fn count_mismatch_in_final_summary_is_rejected() {
        let mut script = String::new();
        script.push_str(&frame_line(
            1,
            7,
            0,
            true,
            "sync_completed",
            serde_json::json!({
                "uidvalidity": 5,
                "fetched_count": 3,
                "skipped_count": 0,
            }),
        ));
        let mut io = io_with_script(&script);
        assert!(io
            .collect_stream(7, Instant::now() + Duration::from_secs(2))
            .is_err());
    }

    #[test]
    fn oversized_outgoing_frame_is_rejected_during_bounded_serialization() {
        let frame = BridgeFrame::request(
            1,
            "sync_channel",
            serde_json::json!({"pad": "A".repeat(crate::ipc::BRIDGE_MAX_FRAME_BYTES)}),
        )
        .unwrap();
        let err = match serialize_frame(&frame) {
            Ok(_) => panic!("超限帧必须在有界序列化阶段被拒绝"),
            Err(err) => err,
        };
        assert!(err.message.contains("4 MiB"));
    }

    #[test]
    fn bounded_writer_stops_at_limit_without_growing() {
        let mut writer = BoundedVecWriter::new(64);
        writer.write_all(&[b'A'; 64]).unwrap();
        let err = writer.write_all(b"B").unwrap_err();
        assert!(err.to_string().contains("frame_too_large"));
        assert_eq!(writer.buf.len(), 64);
        assert!(writer.overflowed);
    }

    #[test]
    fn blocked_stdin_write_is_reaped_by_watchdog() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        } else {
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let bridge = ActiveBridge::from_test_child(child);
        let mut io = BridgeIo::new(Box::new(stdin), BufReader::new(Box::new(stdout)));
        io.attach_bridge(bridge.clone());
        let deadline = Instant::now() + Duration::from_millis(500);
        let started = Instant::now();
        let err = io
            .send_request(
                "sync_channel",
                serde_json::json!({"pad": "A".repeat(3 * 1024 * 1024)}),
                deadline,
            )
            .unwrap_err();
        assert!(
            err.message.contains("超时") || err.message.contains("截止时间"),
            "{}",
            err.message
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            bridge.process.lock().unwrap().is_none(),
            "看门狗必须在超时后终止并回收侧车"
        );
    }

    #[test]
    fn oversized_incoming_frame_is_rejected() {
        let mut script = b"{\"frame_version\":1,\"req_id\":1,\"seq\":0,\"is_final\":true,\"op\":\"sync_completed\",\"pad\":\"".to_vec();
        script.extend(std::iter::repeat(b'A').take(crate::ipc::BRIDGE_MAX_FRAME_BYTES + 1));
        script.extend_from_slice(b"\"}\n");
        let mut io = BridgeIo::new(
            Box::new(Vec::<u8>::new()),
            BufReader::new(Box::new(Cursor::new(script))),
        );
        let err = io.receive(None).unwrap_err();
        assert!(err.message.contains("4 MiB"));
    }

    #[test]
    fn timeout_waiting_for_hanging_sidecar_is_bounded() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("cmd.exe")
                .args(["/C", "ping -n 30 127.0.0.1 >nul"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        } else {
            std::process::Command::new("sleep")
                .arg("30")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let stdout = child.stdout.take().unwrap();
        let mut io = BridgeIo::new(
            Box::new(Vec::<u8>::new()),
            BufReader::new(Box::new(stdout)),
        );
        let started = Instant::now();
        let err = io
            .receive(Some(Instant::now() + Duration::from_millis(150)))
            .unwrap_err();
        assert!(err.message.contains("超时") || err.message.contains("中断"));
        assert!(started.elapsed() < Duration::from_secs(3));
        let bridge = ActiveBridge::from_test_child(child);
        bridge.terminate_and_wait();
        bridge.terminate_and_wait();
    }

    #[test]
    fn debug_redacts_oauth_and_worker_secrets() {
        let frame = OAuthTokenFrame {
            provider: "gmail_oauth2".to_string(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_string(),
            client_id: "client".to_string(),
            client_secret: Some(zeroize::Zeroizing::new("secret-value".to_string())),
            redirect_uri: "http://127.0.0.1:1/callback".to_string(),
            code: Some(zeroize::Zeroizing::new("auth-code".to_string())),
            code_verifier: Some(zeroize::Zeroizing::new("pkce-secret".to_string())),
            refresh_token: Some(zeroize::Zeroizing::new("refresh-value".to_string())),
            grant_type: "authorization_code".to_string(),
            proxy: ProxyEndpointFrame {
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: Some("u".to_string()),
                password: Some("p".to_string()),
            },
            timeout_ms: 1000,
        };
        let debug = format!("{frame:?}");
        for secret in ["secret-value", "auth-code", "pkce-secret", "refresh-value"] {
            assert!(!debug.contains(secret));
        }
        let worker = WorkerSyncFrame {
            channel_id: "mch".to_string(),
            endpoint_url: "https://worker.example/feed".to_string(),
            bearer_token: zeroize::Zeroizing::new("bearer-secret".to_string()),
            proxy: frame.proxy.clone(),
            last_uid: 0,
            max_messages: 10,
            timeout_ms: 1000,
        };
        assert!(!format!("{worker:?}").contains("bearer-secret"));
    }
}
