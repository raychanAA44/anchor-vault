//! Wave R5-2 · 真实浏览器伴生扩展本地桥接层（方案 B 兑现）。
//!
//! 职责：
//! 1. 在已解锁的桌面主进程内拉起本地 Named Pipe / UDS 监听（`\\.\pipe\anchor-vault-native`），
//!    使浏览器伴生扩展通过 `--native-messaging-host` 转发直接连入活体桌面金库，而非孤立锁态进程；
//! 2. 当桌面主进程未启动时，对 `status_probe` / `ping` / `wake_desktop` 返回明确的 `desktop_offline`
//!    或尝试拉起桌面主进程；
//! 3. 提供一键写入 Native Messaging Manifest、写入 HKCU Chrome/Edge 注册表、与三段红绿灯体检能力。

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::native_messaging::{
    encode_native_frame, read_native_frame, run_bridge_host_loop, write_native_frame,
    NativeMaskingMode, NativeMessagingVaultProvider, NativeResponse, MAX_NATIVE_FRAME_BYTES,
    NATIVE_BRIDGE_UNAUTHENTICATED_DETAIL, NATIVE_PROTOCOL_VERSION,
};
use crate::core::storage::envelope::now_millis;
use crate::ipc::{IpcError, IpcErrorCode};
use crate::runtime::VaultRuntime;

pub const DEFAULT_NATIVE_BRIDGE_PIPE: &str = r"\\.\pipe\anchor-vault-native";
pub const NATIVE_HOST_NAME: &str = "local.anchor_vault.bridge";
pub const DEFAULT_EXTENSION_ID: &str = "cjgdelhagddaoadjnadggempigoedcik";
pub const DEFAULT_EXTENSION_ORIGIN: &str =
    "chrome-extension://cjgdelhagddaoadjnadggempigoedcik/";
pub const EVENT_NATIVE_WAKE_REQUESTED: &str = "vault://native-wake-requested";

static DESKTOP_SERVICE_READY: AtomicBool = AtomicBool::new(false);
static LAST_HANDSHAKE_AT_MS: AtomicI64 = AtomicI64::new(0);
static BRIDGE_STARTED: OnceLock<()> = OnceLock::new();

pub fn mark_native_handshake() {
    LAST_HANDSHAKE_AT_MS.store(now_millis(), Ordering::SeqCst);
}

pub fn default_native_bridge_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_NATIVE_BRIDGE_PIPE.to_string()
    }
    #[cfg(not(windows))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return format!("{}/anchor-vault-native.sock", trimmed.trim_end_matches('/'));
            }
        }
        format!("/tmp/anchor-vault-native-{}.sock", std::process::id())
    }
}

// ---------------------------------------------------------------------------
// R5.5 ADV-17 · 256-bit 双向配对密钥（ColdStore 加密落盘，_meta 仅存 cold_blob_id）
// ---------------------------------------------------------------------------

pub const BRIDGE_PAIR_SECRET_LEN: usize = 32;

struct CachedPairSecret {
    epoch: u64,
    /// 按金库数据目录隔离：`session_epoch` 是实例内计数（新实例自 0/1 起），
    /// 仅以 epoch 作键会跨 VaultRuntime 实例误命中他库密钥（多实例并行下必现）。
    data_dir: PathBuf,
    secret: Zeroizing<[u8; 32]>,
}

static PAIR_SECRET_CACHE: OnceLock<Mutex<Option<CachedPairSecret>>> = OnceLock::new();

fn pair_secret_cache() -> &'static Mutex<Option<CachedPairSecret>> {
    PAIR_SECRET_CACHE.get_or_init(|| Mutex::new(None))
}

/// 锁屏 / 全防窥：同步清零本会话配对密钥内存缓存与所有活体 E2E 会话密钥（幂等）。
pub fn on_vault_locked() {
    if let Ok(mut guard) = pair_secret_cache().lock() {
        *guard = None;
    }
    crate::core::native_messaging::on_vault_locked_sessions();
}

/// Travel Mode 激活：即时吊销配对密钥与所有活跃扩展会话 E2E 密钥，驱动长轮询/扩展即刻清零内存授权缓存。
pub fn on_travel_mode_activated() {
    on_vault_locked();
}

/// 读取当前解锁会话有效的 256-bit 配对密钥；锁屏、会话代次变更或未配对一律返回 `None`。
pub fn load_bridge_pair_secret(runtime: &VaultRuntime) -> Option<Zeroizing<[u8; 32]>> {
    if runtime.is_locked() {
        on_vault_locked();
        return None;
    }
    let epoch = runtime.session_epoch();
    let data_dir = runtime.data_dir();
    if let Ok(mut guard) = pair_secret_cache().lock() {
        if let Some(cached) = guard.as_ref() {
            if cached.epoch == epoch && cached.data_dir.as_path() == data_dir {
                return Some(cached.secret.clone());
            }
        }
        *guard = None;
    }
    let secret = runtime
        .with_session(|session| -> Result<Option<Zeroizing<[u8; 32]>>, IpcError> {
            let blob_id = session
                .db
                .query_optional_text(
                    "SELECT value FROM _meta WHERE key = 'browser_bridge_pair_blob_id';",
                )
                .map_err(|e| IpcError::storage(format!("读取桥接配对密钥指针失败: {e}")))?;
            let Some(blob_id) = blob_id else {
                return Ok(None);
            };
            let raw = Zeroizing::new(
                session
                    .cold
                    .get(&blob_id)
                    .map_err(|e| IpcError::storage(format!("解封桥接配对密钥冷块失败: {e}")))?,
            );
            if raw.len() != BRIDGE_PAIR_SECRET_LEN {
                return Err(IpcError::storage("桥接配对密钥冷块长度非法"));
            }
            let mut out = [0u8; BRIDGE_PAIR_SECRET_LEN];
            out.copy_from_slice(&raw);
            Ok(Some(Zeroizing::new(out)))
        })
        .ok()?;
    if let Some(secret) = &secret {
        if let Ok(mut guard) = pair_secret_cache().lock() {
            if !runtime.is_locked() && runtime.session_epoch() == epoch {
                *guard = Some(CachedPairSecret {
                    epoch,
                    data_dir: data_dir.to_path_buf(),
                    secret: secret.clone(),
                });
            } else {
                *guard = None;
            }
        }
    }
    secret
}

/// 轮换 256-bit 配对密钥：冷块加密落盘 → `_meta` 写 `cold_blob_id` → 删除旧冷块。
/// 金库锁定时返回 `Ok(None)`（不轮换、不暴露任何旧密钥）。
pub(crate) fn rotate_bridge_pair_secret(
    runtime: &VaultRuntime,
) -> Result<Option<Zeroizing<[u8; 32]>>, IpcError> {
    if runtime.is_locked() {
        on_vault_locked();
        return Ok(None);
    }
    let secret = Zeroizing::new(
        crate::core::crypto::random_bytes::<BRIDGE_PAIR_SECRET_LEN>()
            .map_err(|e| IpcError::storage(format!("生成桥接配对密钥失败: {e}")))?,
    );
    let epoch = runtime.session_epoch();
    runtime.with_session(|session| -> Result<(), IpcError> {
        let blob = session
            .cold
            .put(&secret[..], Some("application/octet-stream"))
            .map_err(|e| IpcError::storage(format!("加密写入桥接配对密钥失败: {e}")))?;
        let old_blob = session
            .db
            .query_optional_text(
                "SELECT value FROM _meta WHERE key = 'browser_bridge_pair_blob_id';",
            )
            .map_err(|e| IpcError::storage(format!("读取旧桥接配对密钥指针失败: {e}")))?;
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES ('browser_bridge_pair_blob_id', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                rusqlite::params![blob.blob_id],
            )
            .map_err(|e| IpcError::storage(format!("写入桥接配对密钥指针失败: {e}")))?;
        if let Some(old) = old_blob {
            if old != blob.blob_id {
                let _ = session.cold.delete_blob(&old);
            }
        }
        Ok(())
    })?;
    if let Ok(mut guard) = pair_secret_cache().lock() {
        if !runtime.is_locked() && runtime.session_epoch() == epoch {
            *guard = Some(CachedPairSecret {
                epoch,
                data_dir: runtime.data_dir().to_path_buf(),
                secret: secret.clone(),
            });
        } else {
            *guard = None;
        }
    }
    Ok(Some(secret))
}

/// 高危域填充：在桌面端审批队列排队二次确认请求（返回的审批 DTO 不含任何密料）。
pub fn prepare_bridge_high_risk_confirmation(
    runtime: &VaultRuntime,
    entity_id: &str,
    domain: &str,
    probe: &crate::core::agentic_autofill::BrowserPageProbe,
) -> Result<Option<crate::core::agentic_autofill::AgenticAutofillApprovalDto>, IpcError> {
    let approval = crate::core::agentic_autofill::prepare_agentic_autofill(
        runtime,
        "native_bridge",
        "Anchor Vault Browser Bridge",
        &crate::core::mcp_server::McpSessionBoundary::default(),
        domain,
        crate::core::agentic_autofill::AutofillIntent::CredentialsAndTotp,
        None,
        Some(probe.clone()),
    )?;
    if approval.matched_entity_id != entity_id {
        crate::core::agentic_autofill::reject_autofill(
            runtime,
            &approval.request_id,
            Some("高危域二次确认匹配账号与请求实体不一致"),
        );
        return Err(IpcError::not_found(
            "高危域二次确认未匹配到请求的账号实体，已拒绝",
        ));
    }
    Ok(Some(approval))
}

/// Windows Named Pipe 服务端安全描述符：仅当前用户、SYSTEM 与 Administrators 可访问。
/// 使用显式保护 DACL（`D:P`），不继承其它 ACE；每次建管道独立构造并随句柄创建后释放。
#[cfg(windows)]
pub(crate) mod pipe_security {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;

    const SDDL_REVISION_1: u32 = 1;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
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
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    fn encode_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(crate) fn current_user_sid_string() -> io::Result<String> {
        unsafe {
            let mut token = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut needed = 0u32;
            let _ = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                ptr::null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 {
                let err = io::Error::last_os_error();
                let _ = CloseHandle(token);
                return Err(err);
            }
            let mut buffer = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            ) == 0
            {
                let err = io::Error::last_os_error();
                let _ = CloseHandle(token);
                return Err(err);
            }
            let sid = ptr::read_unaligned(buffer.as_ptr() as *const *mut c_void);
            let mut sid_string: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_string) == 0 || sid_string.is_null() {
                let err = io::Error::last_os_error();
                let _ = CloseHandle(token);
                return Err(err);
            }
            let mut len = 0usize;
            while *sid_string.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, len));
            let _ = LocalFree(sid_string as *mut c_void);
            let _ = CloseHandle(token);
            Ok(text)
        }
    }

    pub(crate) fn current_user_sddl() -> io::Result<String> {
        let sid = current_user_sid_string()?;
        Ok(format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"
        ))
    }

    pub(crate) struct PipeSecurity {
        attrs: SecurityAttributes,
        sd: *mut c_void,
    }

    // SAFETY: SecurityAttributes/SD 内存只在 CreateNamedPipeW 调用期间只读传入；
    // 句柄创建完成后由 Drop 统一 LocalFree，不跨线程共享可变状态。
    unsafe impl Send for PipeSecurity {}

    impl PipeSecurity {
        pub(crate) fn new() -> io::Result<Self> {
            let sddl = encode_wide(&current_user_sddl()?);
            let mut sd = ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            let attrs = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd,
                b_inherit_handle: 0,
            };
            Ok(Self { attrs, sd })
        }

        pub(crate) fn as_mut_ptr(&mut self) -> *mut c_void {
            &mut self.attrs as *mut _ as *mut c_void
        }

        #[cfg(test)]
        pub(crate) fn dacl_sddl(&self) -> io::Result<String> {
            const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
            #[link(name = "advapi32")]
            extern "system" {
                fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd: *mut c_void,
                    revision: u32,
                    security_information: u32,
                    string_sd: *mut *mut u16,
                    string_sd_len: *mut u32,
                ) -> i32;
            }
            let mut text: *mut u16 = ptr::null_mut();
            let ok = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    self.sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || text.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0usize;
            unsafe {
                while *text.add(len) != 0 {
                    len += 1;
                }
                let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
                let _ = LocalFree(text as *mut c_void);
                Ok(out)
            }
        }
    }

    impl Drop for PipeSecurity {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                unsafe {
                    let _ = LocalFree(self.sd);
                }
            }
        }
    }
}

/// 桌面 GUI 单实例与既有窗口唤起（仅 Windows）。
/// Native Host / MCP stdio 分支在 `main` 中早退，不经过这里，因此不会占用 GUI 互斥量。
#[cfg(windows)]
pub(crate) mod single_instance {
    use std::io;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE,
    };
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, MUTEX_ALL_ACCESS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    pub(crate) const DESKTOP_SINGLE_INSTANCE_MUTEX: &str =
        r"Local\AnchorVault.Desktop.SingleInstance.v1";
    pub(crate) const DESKTOP_WINDOW_TITLE: &str = "Anchor Vault";

    // Mutex<Option<..>> 允许锁屏洁净重启时先释放再由子进程接管；锁 poison 时恢复内层值。
    static DESKTOP_INSTANCE: OnceLock<Mutex<Option<InstanceMutex>>> = OnceLock::new();

    fn desktop_instance_slot() -> &'static Mutex<Option<InstanceMutex>> {
        DESKTOP_INSTANCE.get_or_init(|| Mutex::new(None))
    }

    fn lock_desktop_instance() -> std::sync::MutexGuard<'static, Option<InstanceMutex>> {
        desktop_instance_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn encode_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(crate) struct InstanceMutex(HANDLE);

    // SAFETY: HANDLE 只是内核对象句柄；静态仅保存所有权，关闭发生在进程退出/Drop。
    unsafe impl Send for InstanceMutex {}
    unsafe impl Sync for InstanceMutex {}

    impl Drop for InstanceMutex {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// 尝试获取命名互斥量；`Ok(None)` 表示其它进程/实例已持有。
    pub(crate) fn try_acquire_named(name: &str) -> io::Result<Option<InstanceMutex>> {
        let wide = encode_wide(name);
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }
            .map_err(|err| io::Error::from_raw_os_error(err.code().0))?;
        let last_error = unsafe { GetLastError() };
        if last_error == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(InstanceMutex(handle)))
    }

    pub(crate) fn is_running_named(name: &str) -> bool {
        let wide = encode_wide(name);
        match unsafe { OpenMutexW(MUTEX_ALL_ACCESS, false, PCWSTR(wide.as_ptr())) } {
            Ok(handle) => {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                true
            }
            Err(_) => false,
        }
    }

    pub(crate) fn desktop_instance_running() -> bool {
        lock_desktop_instance().is_some() || is_running_named(DESKTOP_SINGLE_INSTANCE_MUTEX)
    }

    /// GUI 启动入口调用：首个实例拿到互斥量后在整个进程生命周期持有。
    pub(crate) fn acquire_desktop_single_instance() -> bool {
        let mut held = lock_desktop_instance();
        if held.is_some() {
            return true;
        }
        match try_acquire_named(DESKTOP_SINGLE_INSTANCE_MUTEX) {
            Ok(Some(mutex)) => {
                *held = Some(mutex);
                drop(held);
                true
            }
            _ => false,
        }
    }

    /// 释放本进程持有的桌面单实例互斥量（CloseHandle），供洁净重启子进程无缝接管。
    pub(crate) fn release_desktop_single_instance() {
        let taken = lock_desktop_instance().take();
        drop(taken);
    }

    /// 以 50ms 步进重试获取单实例，直至成功或超时（父进程退出释放互斥量后由子进程接管）。
    pub(crate) fn acquire_desktop_single_instance_with_retry(max_wait: Duration) -> bool {
        let deadline = Instant::now() + max_wait;
        loop {
            if acquire_desktop_single_instance() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50).min(deadline - now));
        }
    }

    /// 唤起既有桌面主窗口：最小化/托盘隐藏时恢复显示并尝试置前。
    pub(crate) fn focus_existing_desktop_window() -> bool {
        let title = encode_wide(DESKTOP_WINDOW_TITLE);
        let hwnd = match unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) } {
            Ok(hwnd) if !hwnd.is_invalid() => hwnd,
            _ => return false,
        };
        unsafe {
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
            let _ = SetForegroundWindow(hwnd);
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserBridgeStatusDto {
    pub desktop_service_ready: bool,
    pub native_host_exe_path: String,
    pub manifest_path: String,
    pub manifest_exists: bool,
    pub chrome_registered: bool,
    pub edge_registered: bool,
    pub extension_dir: String,
    pub extension_dir_exists: bool,
    pub allowed_origins: Vec<String>,
    /// `unregistered` | `ready` | `vault_locked` | `privacy_mask_full`
    pub health_state: String,
    pub last_handshake_at_ms: Option<i64>,
    /// 仅 `vault_browser_bridge_register` 本次响应回显一次（供用户复制到扩展配对），后续 `status` 永不含明文。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret_once: Option<String>,
    /// 当前是否已有可用的 256-bit 配对密钥（锁屏/未知时缺省）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired: Option<bool>,
}

struct AppNativeProvider {
    app: tauri::AppHandle,
}

impl NativeMessagingVaultProvider for AppNativeProvider {
    fn is_unlocked(&self) -> bool {
        let runtime = self.app.state::<VaultRuntime>();
        if runtime.is_locked() {
            on_vault_locked();
            false
        } else {
            mark_native_handshake();
            true
        }
    }

    fn masking_mode(&self) -> NativeMaskingMode {
        current_masking_mode().into()
    }

    fn query_domain(
        &self,
        domain: &str,
    ) -> Result<Vec<crate::core::native_messaging::NativeAccountSummary>, IpcError> {
        mark_native_handshake();
        let state = self.app.state::<VaultRuntime>();
        crate::core::native_messaging::VaultRuntimeNativeProvider::new(state.inner())
            .query_domain(domain)
    }

    fn request_fill(
        &self,
        entity_id: &str,
        domain: &str,
    ) -> Result<crate::core::native_messaging::NativeFillPayload, IpcError> {
        mark_native_handshake();
        let state = self.app.state::<VaultRuntime>();
        crate::core::native_messaging::VaultRuntimeNativeProvider::new(state.inner())
            .request_fill(entity_id, domain)
    }

    fn record_autofill_blocked(&self, domain: &str, reason: &str) {
        let state = self.app.state::<VaultRuntime>();
        crate::core::native_messaging::VaultRuntimeNativeProvider::new(state.inner())
            .record_autofill_blocked(domain, reason);
    }

    fn wake_desktop(&self, reason: Option<&str>) -> Result<(), IpcError> {
        mark_native_handshake();
        if let Some(window) = self.app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
        let _ = self.app.emit(
            EVENT_NATIVE_WAKE_REQUESTED,
            serde_json::json!({
                "reason": reason.unwrap_or("browser_extension"),
                "occurred_at_ms": now_millis(),
            }),
        );
        Ok(())
    }

    fn bridge_pair_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
        let state = self.app.state::<VaultRuntime>();
        load_bridge_pair_secret(state.inner())
    }

    fn is_high_risk_fill(&self, entity_id: &str, domain: &str) -> bool {
        let state = self.app.state::<VaultRuntime>();
        crate::core::native_messaging::VaultRuntimeNativeProvider::new(state.inner())
            .is_high_risk_fill(entity_id, domain)
    }

    fn request_high_risk_confirmation(
        &self,
        entity_id: &str,
        domain: &str,
        probe: &crate::core::agentic_autofill::BrowserPageProbe,
    ) -> Result<Option<String>, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        let approval =
            prepare_bridge_high_risk_confirmation(state.inner(), entity_id, domain, probe)?;
        if let Some(approval) = &approval {
            let _ = self.app.emit(
                crate::core::agentic_autofill::EVENT_AGENTIC_AUTOFILL_REQUESTED,
                approval,
            );
        }
        Ok(approval.map(|a| a.request_id))
    }
}

#[cfg(windows)]
mod win_pipe {
    use std::collections::HashMap;
    use std::io::{self, Read, Write};
    use std::sync::{Mutex, OnceLock};

    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, HANDLE, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_OPERATION_ABORTED,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::CreateEventW;
    use windows::core::PCWSTR;

    const PIPE_BUF_SIZE: u32 = 65_536;
    const GENERIC_READ_FLAG: u32 = 0x8000_0000;
    const GENERIC_WRITE_FLAG: u32 = 0x4000_0000;
    const ERROR_PIPE_CONNECTED_CODE: u32 = 535;

    fn encode_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn live_counts() -> &'static Mutex<HashMap<String, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    pub(super) fn live_instance_count(pipe_name: &str) -> usize {
        live_counts()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(pipe_name)
            .copied()
            .unwrap_or(0)
    }

    /// 手动重置事件的 RAII 守卫：每次异步操作独占一个事件，Drop 时关闭，杜绝句柄泄漏与跨线程共用。
    struct EventGuard(HANDLE);

    impl EventGuard {
        fn new() -> io::Result<Self> {
            let handle = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                .map_err(|_| io::Error::last_os_error())?;
            if handle.is_invalid() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }

        fn handle(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for EventGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn new_overlapped(event: &EventGuard) -> OVERLAPPED {
        OVERLAPPED {
            hEvent: event.handle(),
            ..Default::default()
        }
    }

    /// 等待一次已发起的 overlapped 操作完成并取回实际传输字节数。
    /// 调用方（读路径）负责将 ERROR_BROKEN_PIPE / ERROR_NO_DATA /
    /// ERROR_OPERATION_ABORTED(995，CancelIoEx 正常唤醒) 映射为 EOF。
    fn finish_overlapped(handle: HANDLE, overlapped: &mut OVERLAPPED) -> io::Result<u32> {
        let mut transferred: u32 = 0;
        let result = unsafe {
            GetOverlappedResult(handle, std::ptr::addr_of!(*overlapped), &mut transferred, true)
        };
        if result.is_err() {
            let err = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        Ok(transferred)
    }

    fn is_pipe_eof(err: &io::Error) -> bool {
        err.raw_os_error().is_some_and(|code| {
            code == ERROR_BROKEN_PIPE.0 as i32
                || code == ERROR_NO_DATA.0 as i32
                || code == ERROR_OPERATION_ABORTED.0 as i32
        })
    }

    /// 仅当本进程当前没有任何同名实例存活时才用 FIRST 标志抢占首实例；
    /// 同一服务端后续实例（连接后补位）不加该标志，否则会被系统以 ERROR_ACCESS_DENIED 拒绝。
    /// 服务端与客户端均开启 FILE_FLAG_OVERLAPPED，使同一句柄上读/写线程的
    /// ReadFile/WriteFile 不再被同步 FileObject 锁串行挂起。
    fn pipe_open_mode(first_instance: bool) -> windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES {
        if first_instance {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED
        } else {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        }
    }

    #[cfg(test)]
    pub(super) fn open_mode_flags(first_instance: bool) -> u32 {
        pipe_open_mode(first_instance).0
    }

    pub struct PipeHandle(
        windows::Win32::Foundation::HANDLE,
        String,
    );

    unsafe impl Send for PipeHandle {}
    // SAFETY: 全双工 Named Pipe 句柄允许一个线程阻塞 ReadFile、另一线程并发 WriteFile；
    // 两个线程各自独占读/写方向，写入侧由外部 Mutex 串行化整帧写。
    unsafe impl Sync for PipeHandle {}

    impl PipeHandle {
        pub fn create_server(pipe_name: &str) -> io::Result<Self> {
            Self::create_server_inner(pipe_name, false)
        }

        /// 取消该管道句柄上的全部在途阻塞 I/O，供 stdin EOF 时安全唤醒泵线程。
        pub fn cancel_io(&self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = windows::Win32::System::IO::CancelIoEx(self.0, None);
                }
            }
        }

        /// 对端客户端进程 PID（内核按连接句柄返回，用于进程链强校验）。
        pub fn client_process_id(&self) -> io::Result<u32> {
            let mut pid = 0u32;
            unsafe { GetNamedPipeClientProcessId(self.0, &mut pid) }
                .map_err(|e| io::Error::from_raw_os_error(e.code().0))?;
            if pid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "named pipe client pid unavailable",
                ));
            }
            Ok(pid)
        }

        /// 测试/显式首实例入口：无条件带 FILE_FLAG_FIRST_PIPE_INSTANCE。
        #[cfg(test)]
        pub fn create_first_server(pipe_name: &str) -> io::Result<Self> {
            Self::create_server_inner(pipe_name, true)
        }

        fn create_server_inner(pipe_name: &str, force_first: bool) -> io::Result<Self> {
            let wide = encode_wide(pipe_name);
            let mut counts = live_counts()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let has_live_instance = counts.get(pipe_name).copied().unwrap_or(0) > 0;
            let first_instance = force_first || !has_live_instance;
            let mut security = super::pipe_security::PipeSecurity::new()?;
            let h = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    pipe_open_mode(first_instance),
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_BUF_SIZE,
                    PIPE_BUF_SIZE,
                    0,
                    Some(
                        security.as_mut_ptr()
                            as *const windows::Win32::Security::SECURITY_ATTRIBUTES,
                    ),
                )
            };
            if h.is_invalid() {
                return Err(io::Error::last_os_error());
            }
            *counts.entry(pipe_name.to_string()).or_insert(0) += 1;
            Ok(Self(h, pipe_name.to_string()))
        }

        pub fn wait_client(&self) -> io::Result<()> {
            let event = EventGuard::new()?;
            let mut overlapped = new_overlapped(&event);
            let res = unsafe { ConnectNamedPipe(self.0, Some(&mut overlapped)) };
            if res.is_ok() {
                return Ok(());
            }
            let err = unsafe { GetLastError().0 };
            if err == ERROR_PIPE_CONNECTED_CODE {
                return Ok(());
            }
            if err == ERROR_IO_PENDING.0 {
                finish_overlapped(self.0, &mut overlapped)?;
                return Ok(());
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        pub fn open_client(pipe_name: &str) -> io::Result<Self> {
            let wide = encode_wide(pipe_name);
            let h = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ_FLAG | GENERIC_WRITE_FLAG,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0))?;
            if h.is_invalid() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h, String::new()))
        }
    }

    impl Read for &PipeHandle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let event = EventGuard::new()?;
            let mut overlapped = new_overlapped(&event);
            let mut read_bytes: u32 = 0;
            let res = unsafe {
                ReadFile(
                    self.0,
                    Some(&mut buf[..to_read as usize]),
                    Some(&mut read_bytes),
                    Some(&mut overlapped),
                )
            };
            if res.is_ok() {
                return Ok(read_bytes as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                return match finish_overlapped(self.0, &mut overlapped) {
                    Ok(transferred) => Ok(transferred as usize),
                    Err(e) if is_pipe_eof(&e) => Ok(0),
                    Err(e) => Err(e),
                };
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err.0 as i32))
        }
    }

    impl Write for &PipeHandle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let event = EventGuard::new()?;
            let mut overlapped = new_overlapped(&event);
            let mut written: u32 = 0;
            let res = unsafe {
                WriteFile(
                    self.0,
                    Some(&buf[..to_write as usize]),
                    Some(&mut written),
                    Some(&mut overlapped),
                )
            };
            if res.is_ok() {
                return Ok(written as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                return finish_overlapped(self.0, &mut overlapped).map(|n| n as usize);
            }
            Err(io::Error::from_raw_os_error(err.0 as i32))
        }

        fn flush(&mut self) -> io::Result<()> {
            // 全双工 Named Pipe 禁用 FlushFileBuffers：它会硬阻塞直到对端读完管道缓冲，
            // 双向并发写时极易互锁；WriteFile 本身直接落内核管道缓冲区，无用户态缓存需要刷新。
            Ok(())
        }
    }

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            // 与 create_server_inner 共用同一把 live_counts 锁：先递减计数，
            // 再在同一临界区内 CloseHandle，避免并发 Create 读到旧计数漏带首实例标志。
            let mut counts_guard = if self.1.is_empty() {
                None
            } else {
                Some(
                    live_counts()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                )
            };
            if let (Some(counts), false) = (counts_guard.as_mut(), self.1.is_empty()) {
                if let Some(count) = counts.get_mut(&self.1) {
                    if *count <= 1 {
                        counts.remove(&self.1);
                    } else {
                        *count -= 1;
                    }
                }
            }
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
            drop(counts_guard);
        }
    }
}

// ---------------------------------------------------------------------------
// R5.5 ADV-17 · Windows 宿主进程链核验（同安装 anchor-vault.exe + 受信浏览器父进程）
// ---------------------------------------------------------------------------

/// 受信浏览器父进程白名单（小写 exe 基名）。
pub(crate) const TRUSTED_BRIDGE_PARENTS: &[&str] =
    &["chrome.exe", "msedge.exe", "brave.exe", "arc.exe"];

fn normalize_exe_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

fn exe_basename(path: &str) -> String {
    let norm = normalize_exe_path(path);
    norm.rsplit('\\').next().unwrap_or("").to_string()
}

/// 纯判定（可单测 / 可注入）：对端必须为同安装路径 `anchor-vault.exe`，
/// 且父进程基名位于受信浏览器白名单。
pub(crate) fn verify_peer_chain_decision(
    expected_exe: &str,
    peer_exe: &str,
    parent_exe: &str,
    child_pid: u32,
    parent_pid: u32,
) -> Result<(), &'static str> {
    if child_pid == 0 || parent_pid == 0 || child_pid == parent_pid {
        return Err("invalid_pid_chain");
    }
    let expected = normalize_exe_path(expected_exe);
    let peer = normalize_exe_path(peer_exe);
    if expected.is_empty() || peer != expected {
        return Err("peer_exe_mismatch");
    }
    let expected_base = exe_basename(&expected);
    if expected_base != "anchor-vault.exe" && expected_base != "anchor-vault" {
        return Err("expected_exe_not_anchor_vault");
    }
    let parent_base = exe_basename(parent_exe);
    if !TRUSTED_BRIDGE_PARENTS.iter().any(|b| *b == parent_base) {
        return Err("untrusted_parent_browser");
    }
    Ok(())
}

#[cfg(windows)]
mod peer_guard {
    use std::ffi::c_void;
    use std::io;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        #[link_name = "CloseHandle"]
        fn ToolhelpCloseHandle(handle: *mut c_void) -> i32;
    }

    fn query_process_image_path(pid: u32) -> io::Result<String> {
        let handle: HANDLE =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                .map_err(|e| io::Error::from_raw_os_error(e.code().0))?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let res = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
        };
        let _ = unsafe { CloseHandle(handle) };
        res.map_err(|e| io::Error::from_raw_os_error(e.code().0))?;
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        Ok(crate::mail::bridge::strip_windows_verbatim_prefix(&raw))
    }

    fn parent_pid_of(pid: u32) -> io::Result<u32> {
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        let invalid = -1isize as *mut c_void;
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == invalid {
            return Err(io::Error::last_os_error());
        }
        let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) } != 0;
        while ok {
            if entry.th32_process_id == pid {
                let ppid = entry.th32_parent_process_id;
                unsafe { ToolhelpCloseHandle(snap) };
                return Ok(ppid);
            }
            ok = unsafe { Process32NextW(snap, &mut entry) } != 0;
        }
        unsafe { ToolhelpCloseHandle(snap) };
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "process not present in toolhelp snapshot",
        ))
    }

    /// 采集真实对端进程链并执行纯判定（失败时生产服务端直接断开连接）。
    pub(super) fn verify_named_pipe_peer(
        pipe: &super::win_pipe::PipeHandle,
    ) -> Result<(), &'static str> {
        let pid = pipe.client_process_id().map_err(|_| "client_pid_unavailable")?;
        let peer_exe = query_process_image_path(pid).map_err(|_| "peer_image_unavailable")?;
        let ppid = parent_pid_of(pid).map_err(|_| "parent_pid_unavailable")?;
        let parent_exe = query_process_image_path(ppid).map_err(|_| "parent_image_unavailable")?;
        let expected = std::env::current_exe()
            .map(|p| crate::mail::bridge::strip_windows_verbatim_prefix(&p.to_string_lossy()))
            .unwrap_or_else(|_| "anchor-vault.exe".to_string());
        super::verify_peer_chain_decision(&expected, &peer_exe, &parent_exe, pid, ppid)
    }
}

/// 在桌面主进程启动本地 Native Bridge 监听线程（幂等）。
pub fn start_native_bridge_server(app: tauri::AppHandle) {
    BRIDGE_STARTED.get_or_init(|| {
        let endpoint = default_native_bridge_endpoint();
        let _ = thread::Builder::new()
            .name("anchor-native-bridge".to_string())
            .spawn(move || {
                run_bridge_server_loop(endpoint, app);
            });
    });
}

#[cfg(windows)]
fn run_bridge_server_loop(endpoint: String, app: tauri::AppHandle) {
    let first = match win_pipe::PipeHandle::create_server(&endpoint) {
        Ok(p) => {
            DESKTOP_SERVICE_READY.store(true, Ordering::SeqCst);
            p
        }
        Err(_) => return,
    };
    let mut next_pipe = Some(first);
    loop {
        let pipe = match next_pipe.take() {
            Some(p) => p,
            None => match win_pipe::PipeHandle::create_server(&endpoint) {
                Ok(p) => p,
                Err(_) => {
                    thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
            },
        };
        if pipe.wait_client().is_err() {
            continue;
        }
        // R5.5 ADV-17：仅放行同一安装 anchor-vault.exe（受信浏览器所生）的命名管道连接。
        let peer_ok = peer_guard::verify_named_pipe_peer(&pipe).is_ok();
        next_pipe = win_pipe::PipeHandle::create_server(&endpoint).ok();
        if !peer_ok {
            // ADV-17 / G-05：未通过进程链白名单的对端也要在关闭前收到明确拒连帧，
            // 避免客户端只看到 0 字节 / ERROR_BROKEN_PIPE 而无法区分鉴权拒绝语义。
            let _ = thread::Builder::new()
                .name("anchor-native-reject".to_string())
                .spawn(move || {
                    let mut reader = &pipe;
                    let mut writer = &pipe;
                    serve_rejected_peer(&mut reader, &mut writer);
                });
            continue;
        }
        let app_clone = app.clone();
        let _ = thread::Builder::new()
            .name("anchor-native-client".to_string())
            .spawn(move || {
                let provider = AppNativeProvider { app: app_clone };
                let mut reader = &pipe;
                let mut writer = &pipe;
                let _ = run_bridge_host_loop(&mut reader, &mut writer, &provider);
            });
    }
}

#[cfg(not(windows))]
fn run_bridge_server_loop(endpoint: String, app: tauri::AppHandle) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = std::fs::remove_file(&endpoint);
    let listener = match UnixListener::bind(&endpoint) {
        Ok(l) => {
            let _ = std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600));
            DESKTOP_SERVICE_READY.store(true, Ordering::SeqCst);
            l
        }
        Err(_) => return,
    };
    for stream in listener.incoming().flatten() {
        let app_clone = app.clone();
        let _ = thread::Builder::new()
            .name("anchor-native-client".to_string())
            .spawn(move || {
                let provider = AppNativeProvider { app: app_clone };
                let mut reader = &stream;
                let mut writer = &stream;
                let _ = run_bridge_host_loop(&mut reader, &mut writer, &provider);
            });
    }
}

/// 对未鉴权 / 非白名单对端：最多读取 1 帧请求后写回明确拒连帧，绝不触碰 provider 或密料。
fn serve_rejected_peer<R: Read, W: Write>(reader: &mut R, writer: &mut W) {
    let received = read_stdio_frame_raw(reader);
    if !matches!(received, Ok(None)) {
        let rejection = unauthenticated_rejection_frame();
        let _ = writer.write_all(&rejection);
        let _ = writer.flush();
    }
}

/// 未鉴权 / 非白名单对端的标准拒连响应帧：`forbidden` + `NATIVE_BRIDGE_UNAUTHENTICATED`，零密料。
fn unauthenticated_rejection_frame() -> Vec<u8> {
    let response = NativeResponse::err(
        None,
        IpcError {
            code: IpcErrorCode::Forbidden,
            message: "本地桥接连接未通过进程链白名单或配对认证，已拒绝敏感指令".to_string(),
            detail: Some(NATIVE_BRIDGE_UNAUTHENTICATED_DETAIL.to_string()),
        },
    );
    encode_native_frame(&response).unwrap_or_else(|_| Vec::new())
}

fn offline_fallback_response(req_val: &serde_json::Value) -> NativeResponse {
    let op = req_val.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let req_id = req_val.get("req_id").cloned();
    let mut resp = match op {
        "status_probe" => NativeResponse {
            ok: true,
            version: NATIVE_PROTOCOL_VERSION,
            op: Some("status_probe".to_string()),
            status: Some("desktop_offline".to_string()),
            message: Some("Anchor Vault 桌面端未运行，请先启动桌面端".to_string()),
            locked: Some(true),
            masking_mode: None,
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            nonce: None,
            error: None,
        },
        "ping" => NativeResponse {
            ok: true,
            version: NATIVE_PROTOCOL_VERSION,
            op: Some("ping".to_string()),
            status: Some("desktop_offline".to_string()),
            message: None,
            locked: Some(true),
            masking_mode: None,
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            nonce: None,
            error: None,
        },
        "wake_desktop" => {
            let launched = spawn_desktop_app().is_ok();
            if launched {
                NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("wake_desktop".to_string()),
                    status: Some("waking".to_string()),
                    message: Some("正在启动 Anchor Vault 桌面端...".to_string()),
                    locked: Some(true),
                    masking_mode: None,
                    items: None,
                    fill: None,
                    autofill: None,
                    req_id: None,
                    nonce: None,
                    error: None,
                }
            } else {
                NativeResponse::err(
                    Some("wake_desktop"),
                    IpcError::storage("无法自动启动 Anchor Vault 桌面端，请手动打开桌面应用"),
                )
            }
        }
        other => NativeResponse::err(
            if other.is_empty() { None } else { Some(other) },
            IpcError::crypto_locked("Anchor Vault 桌面端未运行或金库已锁定"),
        ),
    };
    resp.req_id = req_id;
    resp
}

fn spawn_desktop_app() -> std::io::Result<()> {
    #[cfg(windows)]
    if single_instance::desktop_instance_running() {
        // 已有 GUI 实例（哪怕管道暂时不可达）优先唤起既有窗口，绝不再拉起第二个桌面进程。
        let _ = single_instance::focus_existing_desktop_window();
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}

/// `--native-messaging-host` 模式入口：优先把浏览器 stdin 帧实时转发至活体桌面进程 Named Pipe；
/// 升级为单一持久连接复用（连接级配对认证态跨帧保持）+ 并发响应泵，长轮询不阻塞快速指令；
/// 若桌面进程未运行，则按 `desktop_offline` 契约降级响应。
pub fn forward_stdio_to_live_desktop_or_offline<R: Read, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    endpoint_override: Option<&str>,
) -> Result<usize, IpcError> {
    let endpoint = endpoint_override
        .map(ToString::to_string)
        .unwrap_or_else(default_native_bridge_endpoint);
    let mut processed = 0usize;
    loop {
        let frame = match read_stdio_frame_raw(reader) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(processed),
            Err(err) => {
                let resp = NativeResponse::err(None, err.clone());
                let _ = write_native_frame(writer, &resp);
                return Err(err);
            }
        };
        processed = processed.saturating_add(1);
        match connect_desktop_conn(&endpoint) {
            Ok(conn) => {
                return proxy_desktop_session(reader, writer, conn, frame, processed);
            }
            Err(_) => {
                let req_val = decode_frame_json(&frame);
                let fallback = offline_fallback_response(&req_val);
                let resp = encode_native_frame(&fallback)
                    .map_err(|e| IpcError::storage(e.message))?;
                writer.write_all(&resp).map_err(|e| {
                    IpcError::storage(format!("写入 Native Messaging 帧失败: {e}"))
                })?;
                writer.flush().map_err(|e| {
                    IpcError::storage(format!("刷新 Native Messaging 输出流失败: {e}"))
                })?;
            }
        }
    }
}

fn decode_frame_json(frame: &[u8]) -> serde_json::Value {
    let mut cursor = std::io::Cursor::new(frame);
    read_native_frame(&mut cursor).unwrap_or(serde_json::Value::Null)
}

fn read_stdio_frame_raw<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, IpcError> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(IpcError::storage(format!(
                    "读取 Native Messaging 帧头失败: {err}"
                )))
            }
        }
    }
    let mut header = [0u8; 4];
    header[0] = first[0];
    reader
        .read_exact(&mut header[1..])
        .map_err(|err| IpcError::invalid_argument(format!("Native Messaging 帧头截断: {err}")))?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    let mut buf = vec![0u8; 4 + declared];
    buf[..4].copy_from_slice(&header);
    reader
        .read_exact(&mut buf[4..])
        .map_err(|err| IpcError::invalid_argument(format!("Native Messaging 帧体截断: {err}")))?;
    Ok(Some(buf))
}

#[cfg(windows)]
type DesktopConn = win_pipe::PipeHandle;
#[cfg(not(windows))]
type DesktopConn = std::os::unix::net::UnixStream;

fn connect_desktop_conn(endpoint: &str) -> std::io::Result<DesktopConn> {
    #[cfg(windows)]
    {
        win_pipe::PipeHandle::open_client(endpoint)
    }
    #[cfg(not(windows))]
    {
        std::os::unix::net::UnixStream::connect(endpoint)
    }
}

fn read_conn_frame<C>(conn: &C) -> std::io::Result<Option<Vec<u8>>>
where
    for<'a> &'a C: Read,
{
    let mut r = conn;
    let mut header = [0u8; 4];
    loop {
        match r.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    r.read_exact(&mut header[1..])?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_NATIVE_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid response frame length",
        ));
    }
    let mut out = vec![0u8; 4 + len];
    out[..4].copy_from_slice(&header);
    r.read_exact(&mut out[4..])?;
    Ok(Some(out))
}

fn write_conn_frame<C>(conn: &C, frame: &[u8]) -> std::io::Result<()>
where
    for<'a> &'a C: Write,
{
    let mut w = conn;
    w.write_all(frame)?;
    w.flush()
}

fn write_out_frame<W: Write>(out_mu: &std::sync::Mutex<&mut W>, frame: &[u8]) {
    if let Ok(mut w) = out_mu.lock() {
        let _ = w.write_all(frame);
        let _ = w.flush();
    }
}

fn write_offline_fallback<W: Write>(out_mu: &std::sync::Mutex<&mut W>, frame: &[u8]) {
    let req_val = decode_frame_json(frame);
    let fallback = offline_fallback_response(&req_val);
    if let Ok(resp) = encode_native_frame(&fallback) {
        write_out_frame(out_mu, &resp);
    }
}

#[cfg(windows)]
fn cancel_blocking_read(_thread: &std::thread::Thread, conn: &win_pipe::PipeHandle) {
    conn.cancel_io();
}

#[cfg(not(windows))]
fn cancel_blocking_read(_thread: &std::thread::Thread, conn: &std::os::unix::net::UnixStream) {
    let _ = conn.shutdown(std::net::Shutdown::Both);
}

fn proxy_desktop_session<R: Read, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    conn: DesktopConn,
    first_frame: Vec<u8>,
    processed_so_far: usize,
) -> Result<usize, IpcError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let out_mu = std::sync::Mutex::new(writer);
    let online = AtomicBool::new(true);
    let sent = AtomicUsize::new(0);
    let recv = AtomicUsize::new(0);
    let out_ref = &out_mu;
    let online_ref = &online;
    let sent_ref = &sent;
    let recv_ref = &recv;
    let conn_ref = &conn;

    std::thread::scope(|scope| -> Result<usize, IpcError> {
        let pump = scope.spawn(move || loop {
            match read_conn_frame(conn_ref) {
                Ok(Some(resp)) => {
                    write_out_frame(out_ref, &resp);
                    recv_ref.fetch_add(1, Ordering::SeqCst);
                }
                _ => {
                    online_ref.store(false, Ordering::SeqCst);
                    break;
                }
            }
        });
        let mut processed = processed_so_far;
        let mut loop_err: Option<IpcError> = None;
        if write_conn_frame(conn_ref, &first_frame).is_ok() {
            sent_ref.fetch_add(1, Ordering::SeqCst);
        } else {
            online_ref.store(false, Ordering::SeqCst);
            write_offline_fallback(out_ref, &first_frame);
        }
        loop {
            let frame = match read_stdio_frame_raw(reader) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(err) => {
                    let resp = NativeResponse::err(None, err.clone());
                    if let Ok(resp_frame) = encode_native_frame(&resp) {
                        write_out_frame(out_ref, &resp_frame);
                    }
                    loop_err = Some(err);
                    break;
                }
            };
            processed = processed.saturating_add(1);
            if online.load(Ordering::SeqCst) && write_conn_frame(conn_ref, &frame).is_ok() {
                sent_ref.fetch_add(1, Ordering::SeqCst);
            } else {
                online_ref.store(false, Ordering::SeqCst);
                write_offline_fallback(out_ref, &frame);
            }
        }
        if loop_err.is_none() {
            // stdin EOF：短暂等待在途响应落盘，再中断泵线程阻塞读取以安全退出
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
            while recv.load(Ordering::SeqCst) < sent.load(Ordering::SeqCst)
                && online.load(Ordering::SeqCst)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        for _ in 0..20 {
            if pump.is_finished() {
                break;
            }
            cancel_blocking_read(pump.thread(), conn_ref);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = pump.join();
        match loop_err {
            Some(err) => Err(err),
            None => Ok(processed),
        }
    })
}

pub fn resolve_native_host_exe_path() -> String {
    if let Ok(exe) = std::env::current_exe() {
        return crate::mail::bridge::strip_windows_verbatim_prefix(&exe.to_string_lossy());
    }
    if cfg!(windows) {
        "anchor-vault.exe".to_string()
    } else {
        "anchor-vault".to_string()
    }
}

pub fn default_manifest_path(base_dir: Option<&Path>) -> PathBuf {
    let dir = base_dir.map(PathBuf::from).unwrap_or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("XDG_DATA_HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AnchorVault")
    });
    dir.join("native-host")
        .join(format!("{NATIVE_HOST_NAME}.json"))
}

fn resolve_extension_dir_from(candidates: &[PathBuf], fallback: PathBuf) -> PathBuf {
    for c in candidates {
        if c.join("manifest.json").is_file() {
            return c.canonicalize().unwrap_or_else(|_| c.clone());
        }
    }
    fallback
}

pub fn resolve_extension_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &exe_dir {
        // 安装态固定优先命中 exe 同级的 Tauri 资源目录。
        candidates.push(dir.join("browser-bridge"));
        candidates.push(dir.join("resources").join("browser-bridge"));
    }
    #[cfg(debug_assertions)]
    {
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("packages").join("browser-bridge"));
            candidates.push(cwd.join("..").join("packages").join("browser-bridge"));
        }
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("packages")
                .join("browser-bridge"),
        );
    }
    // 找不到时只回退到安装态预期位置，绝不把编译机源码路径当作在线目录返回。
    let fallback = exe_dir
        .map(|dir| dir.join("browser-bridge"))
        .unwrap_or_else(|| PathBuf::from("browser-bridge"));
    resolve_extension_dir_from(&candidates, fallback)
}

pub fn normalize_extension_origin(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    let id_part = if let Some(rest) = trimmed.strip_prefix("chrome-extension://") {
        rest.trim_end_matches('/')
    } else {
        trimmed
    };
    if id_part.len() != 32 || !id_part.chars().all(|c| ('a'..='p').contains(&c)) {
        return Err(IpcError::validation_failed(format!(
            "扩展 ID 格式非法（需 32 位 a-p 小写字符）: {raw}"
        )));
    }
    Ok(format!("chrome-extension://{id_part}/"))
}

fn read_manifest_origins(manifest_path: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    val.get("allowed_origins")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(windows)]
fn check_hkcu_native_host(subkey: &str, expected_manifest: &str) -> bool {
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ, REG_SZ,
    };
    use windows::core::PCWSTR;

    let wide_key: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = windows::Win32::System::Registry::HKEY::default();
    let open_res = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wide_key.as_ptr()), Some(0), KEY_READ, &mut hkey) };
    if open_res.is_err() {
        return false;
    }
    let mut buf = [0u16; 1024];
    let mut byte_len = (buf.len() * 2) as u32;
    let mut val_type = REG_SZ;
    let query_res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR::null(),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut byte_len),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if query_res.is_err() || byte_len < 2 {
        return false;
    }
    let u16_len = (byte_len as usize / 2).saturating_sub(1);
    let actual = String::from_utf16_lossy(&buf[..u16_len]);
    actual.eq_ignore_ascii_case(expected_manifest)
}

#[cfg(not(windows))]
fn check_hkcu_native_host(_subkey: &str, _expected_manifest: &str) -> bool {
    false
}

#[cfg(windows)]
fn write_hkcu_native_host(subkey: &str, manifest_path: &str) -> Result<(), IpcError> {
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows::core::PCWSTR;

    let wide_key: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = windows::Win32::System::Registry::HKEY::default();
    let res = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide_key.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if res.is_err() {
        return Err(IpcError::storage(format!(
            "写入注册表键 HKCU\\{subkey} 失败"
        )));
    }
    let wide_val: Vec<u16> = manifest_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let byte_slice = unsafe {
        std::slice::from_raw_parts(wide_val.as_ptr() as *const u8, wide_val.len() * 2)
    };
    let set_res = unsafe { RegSetValueExW(hkey, PCWSTR::null(), Some(0), REG_SZ, Some(byte_slice)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res.is_err() {
        return Err(IpcError::storage(format!(
            "设置注册表值 HKCU\\{subkey} 失败"
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_hkcu_native_host(_subkey: &str, _manifest_path: &str) -> Result<(), IpcError> {
    Ok(())
}

pub fn get_browser_bridge_status(
    runtime: &VaultRuntime,
    manifest_base_dir: Option<&Path>,
) -> BrowserBridgeStatusDto {
    let manifest_path = default_manifest_path(manifest_base_dir);
    let manifest_str = crate::mail::bridge::strip_windows_verbatim_prefix(
        &manifest_path.to_string_lossy(),
    );
    let manifest_exists = manifest_path.is_file();
    let chrome_subkey = format!(r"Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}");
    let edge_subkey = format!(r"Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}");
    let chrome_registered = manifest_exists && check_hkcu_native_host(&chrome_subkey, &manifest_str);
    let edge_registered = manifest_exists && check_hkcu_native_host(&edge_subkey, &manifest_str);
    let ext_dir = resolve_extension_dir();
    let ext_str = crate::mail::bridge::strip_windows_verbatim_prefix(&ext_dir.to_string_lossy());
    let ext_exists = ext_dir.join("manifest.json").is_file();
    let allowed_origins = read_manifest_origins(&manifest_path);

    let locked = runtime.is_locked();
    let masking = current_masking_mode();
    let health_state = browser_bridge_health_state(
        manifest_exists,
        chrome_registered,
        edge_registered,
        locked,
        masking,
    );

    let last_hs = LAST_HANDSHAKE_AT_MS.load(Ordering::SeqCst);
    BrowserBridgeStatusDto {
        desktop_service_ready: DESKTOP_SERVICE_READY.load(Ordering::SeqCst),
        native_host_exe_path: resolve_native_host_exe_path(),
        manifest_path: manifest_str,
        manifest_exists,
        chrome_registered,
        edge_registered,
        extension_dir: ext_str,
        extension_dir_exists: ext_exists,
        allowed_origins,
        health_state: health_state.to_string(),
        last_handshake_at_ms: if last_hs > 0 { Some(last_hs) } else { None },
        pair_secret_once: None,
        paired: Some(load_bridge_pair_secret(runtime).is_some()),
    }
}

fn browser_bridge_health_state(
    manifest_exists: bool,
    chrome_registered: bool,
    edge_registered: bool,
    locked: bool,
    masking: V6MaskingMode,
) -> &'static str {
    if !manifest_exists || (!chrome_registered && !edge_registered) {
        "unregistered"
    } else if locked {
        "vault_locked"
    } else if masking == V6MaskingMode::Full {
        "privacy_mask_full"
    } else {
        "ready"
    }
}

fn build_native_host_origins(
    existing_origins: Vec<String>,
    extension_ids: Option<Vec<String>>,
) -> Result<Vec<String>, IpcError> {
    // 固定发布扩展始终可用；历史已登记源与调用方传入的自定义源仅做去重追加。
    let default_origin = normalize_extension_origin(DEFAULT_EXTENSION_ID)
        .unwrap_or_else(|_| DEFAULT_EXTENSION_ORIGIN.to_string());
    let mut origins = vec![default_origin];
    for existing in existing_origins {
        if !origins.contains(&existing) {
            origins.push(existing);
        }
    }
    if let Some(ids) = extension_ids {
        for id in ids {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_extension_origin(trimmed)?;
            if !origins.contains(&norm) {
                origins.push(norm);
            }
        }
    }
    Ok(origins)
}

pub fn register_native_messaging_host(
    runtime: &VaultRuntime,
    extension_ids: Option<Vec<String>>,
    manifest_base_dir: Option<&Path>,
) -> Result<BrowserBridgeStatusDto, IpcError> {
    let manifest_path = default_manifest_path(manifest_base_dir);
    let origins = build_native_host_origins(
        read_manifest_origins(&manifest_path),
        extension_ids,
    )?;

    if let Some(parent) = manifest_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| IpcError::storage(format!("创建 Native Host 清单目录失败: {e}")))?;
    }
    let manifest_json = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Anchor Vault zero-network Native Messaging host",
        "path": resolve_native_host_exe_path(),
        "type": "stdio",
        "allowed_origins": origins,
    });
    let serialized = serde_json::to_string_pretty(&manifest_json)
        .map_err(|e| IpcError::storage(format!("序列化 Native Host 清单失败: {e}")))?;
    std::fs::write(&manifest_path, serialized)
        .map_err(|e| IpcError::storage(format!("写入 Native Host 清单失败: {e}")))?;

    let manifest_str = crate::mail::bridge::strip_windows_verbatim_prefix(
        &manifest_path.to_string_lossy(),
    );
    let chrome_subkey = format!(r"Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}");
    let edge_subkey = format!(r"Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}");
    write_hkcu_native_host(&chrome_subkey, &manifest_str)?;
    write_hkcu_native_host(&edge_subkey, &manifest_str)?;

    // 本地桥接配对加固：每次一键注册轮换 256-bit 双向配对密钥并仅在本次响应回显一次
    let rotated = rotate_bridge_pair_secret(runtime)?;
    let mut dto = get_browser_bridge_status(runtime, manifest_base_dir);
    if let Some(secret) = rotated {
        dto.pair_secret_once = Some(crate::core::crypto::hex_encode(&secret[..]));
        dto.paired = Some(true);
    }
    Ok(dto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn offline_fallback_handles_status_probe_and_blocks_query() {
        let probe_req = encode_native_frame(&serde_json::json!({
            "op": "status_probe",
            "version": 1
        }))
        .unwrap();
        let mut r = Cursor::new(probe_req);
        let mut w = Vec::new();
        let n = forward_stdio_to_live_desktop_or_offline(
            &mut r,
            &mut w,
            Some(r"\\.\pipe\anchor-vault-nonexistent-test-pipe"),
        )
        .unwrap();
        assert_eq!(n, 1);
        let mut out_cur = Cursor::new(w);
        let val = read_native_frame(&mut out_cur).unwrap();
        assert_eq!(val["ok"], true);
        assert_eq!(val["status"], "desktop_offline");
        assert_eq!(val["locked"], true);

        let query_req = encode_native_frame(&serde_json::json!({
            "op": "query_domain",
            "version": 1,
            "domain": "github.com"
        }))
        .unwrap();
        let mut r2 = Cursor::new(query_req);
        let mut w2 = Vec::new();
        forward_stdio_to_live_desktop_or_offline(
            &mut r2,
            &mut w2,
            Some(r"\\.\pipe\anchor-vault-nonexistent-test-pipe"),
        )
        .unwrap();
        let mut out_cur2 = Cursor::new(w2);
        let val2 = read_native_frame(&mut out_cur2).unwrap();
        assert_eq!(val2["ok"], false);
        assert_eq!(val2["error"]["code"], "crypto_locked");
    }

    #[test]
    fn extension_origin_validation_accepts_32_char_id_and_rejects_bad() {
        assert_eq!(
            normalize_extension_origin("abcdefghijklmnopabcdefghijklmnop").unwrap(),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
        assert_eq!(
            normalize_extension_origin("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
                .unwrap(),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
        assert!(normalize_extension_origin("bad-id").is_err());
        assert!(normalize_extension_origin("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
    }

    #[test]
    fn default_extension_id_is_fixed_and_custom_ids_are_appended() {
        assert_eq!(DEFAULT_EXTENSION_ID.len(), 32);
        assert!(DEFAULT_EXTENSION_ID.chars().all(|c| ('a'..='p').contains(&c)));
        assert_eq!(
            DEFAULT_EXTENSION_ORIGIN,
            format!("chrome-extension://{DEFAULT_EXTENSION_ID}/")
        );

        let default_only = build_native_host_origins(Vec::new(), None).unwrap();
        assert_eq!(default_only, vec![DEFAULT_EXTENSION_ORIGIN.to_string()]);

        let custom = "abcdefghijklmnopabcdefghijklmnop";
        let with_custom =
            build_native_host_origins(vec![], Some(vec![custom.to_string(), custom.to_string()]))
                .unwrap();
        assert_eq!(with_custom.len(), 2);
        assert_eq!(with_custom[0], DEFAULT_EXTENSION_ORIGIN);
        assert_eq!(
            with_custom[1],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
    }

    #[test]
    fn installed_extension_dir_wins_and_missing_install_never_returns_source_path() {
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "av-native-extdir-test-{}-{}",
            std::process::id(),
            now_millis()
        ));
        let install_ext = root.join("install").join("browser-bridge");
        let repo_ext = root.join("repo").join("packages").join("browser-bridge");
        fs::create_dir_all(&install_ext).unwrap();
        fs::create_dir_all(&repo_ext).unwrap();
        fs::write(install_ext.join("manifest.json"), "{}").unwrap();
        fs::write(repo_ext.join("manifest.json"), "{}").unwrap();

        let picked = resolve_extension_dir_from(
            &[install_ext.clone(), repo_ext],
            root.join("fallback"),
        );
        assert_eq!(picked, install_ext.canonicalize().unwrap());

        let missing_install = root.join("empty-install");
        let expected_fallback = missing_install.join("browser-bridge");
        let picked = resolve_extension_dir_from(
            std::slice::from_ref(&expected_fallback),
            expected_fallback.clone(),
        );
        assert_eq!(picked, expected_fallback);
        assert!(!picked.starts_with(Path::new(env!("CARGO_MANIFEST_DIR"))));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dev_extension_dir_resolves_runtime_manifest() {
        let dir = resolve_extension_dir();
        assert!(dir.join("manifest.json").is_file(), "dir={}", dir.display());
        assert!(dir.join("src").join("protocol.js").is_file());
    }

    #[test]
    fn handshake_health_states_cover_ready_locked_masked_and_offline() {
        assert_eq!(
            browser_bridge_health_state(true, true, false, false, V6MaskingMode::Balanced),
            "ready"
        );
        assert_eq!(
            browser_bridge_health_state(true, true, false, true, V6MaskingMode::Balanced),
            "vault_locked"
        );
        assert_eq!(
            browser_bridge_health_state(true, true, false, false, V6MaskingMode::Full),
            "privacy_mask_full"
        );
        assert_eq!(
            browser_bridge_health_state(false, false, false, false, V6MaskingMode::Balanced),
            "unregistered"
        );

        let ping = encode_native_frame(&serde_json::json!({
            "op": "ping",
            "version": 1
        }))
        .unwrap();
        let mut r = Cursor::new(ping);
        let mut w = Vec::new();
        let n = forward_stdio_to_live_desktop_or_offline(
            &mut r,
            &mut w,
            Some(r"\\.\pipe\anchor-vault-native-test-offline-pipe"),
        )
        .unwrap();
        assert_eq!(n, 1);
        let val = read_native_frame(&mut Cursor::new(w)).unwrap();
        assert_eq!(val["status"], "desktop_offline");
        assert_eq!(val["locked"], true);
    }

    #[cfg(windows)]
    #[test]
    fn windows_pipe_dacl_is_user_only_and_first_instance_claim_is_exclusive() {
        let sid = pipe_security::current_user_sid_string().expect("current user sid");
        let sddl = pipe_security::current_user_sddl().expect("current user sddl");
        assert!(sddl.starts_with("D:P("));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{sid})")));
        assert!(!sddl.contains(";;;WD)"));
        assert!(!sddl.contains(";;;AU)"));

        let security = pipe_security::PipeSecurity::new().expect("pipe security");
        let round = security.dacl_sddl().expect("dacl round trip");
        assert!(round.starts_with("D:P"));
        // 管理员账号的 SID 回读时可能被系统折叠为 SDDL 别名（如 LA），只校验 ACE 数量与拒绝面。
        assert_eq!(round.matches("(A;;GA;;;").count(), 3, "round={round}");
        assert!(round.contains("(A;;GA;;;SY)"));
        assert!(round.contains("(A;;GA;;;BA)"));
        assert!(!round.contains(";;;WD)"));

        let name = format!(
            r"\\.\pipe\anchor-vault-native-sec-test-{}-{}",
            std::process::id(),
            now_millis()
        );
        let first = win_pipe::PipeHandle::create_first_server(&name).expect("first instance");
        let duplicate = win_pipe::PipeHandle::create_first_server(&name)
            .err()
            .expect("duplicate first-instance claim must be rejected");
        assert_eq!(duplicate.raw_os_error(), Some(5));
        let next = win_pipe::PipeHandle::create_server(&name)
            .expect("same server may create follow-up instances");
        assert_eq!(win_pipe::open_mode_flags(true) & 0x0008_0000, 0x0008_0000);
        assert_eq!(win_pipe::open_mode_flags(false) & 0x0008_0000, 0);
        drop(next);
        drop(first);
        let reclaimed =
            win_pipe::PipeHandle::create_first_server(&name).expect("reclaim after close");
        drop(reclaimed);
    }

    #[cfg(windows)]
    #[test]
    fn windows_pipe_live_instance_count_tracks_and_serializes_create_drop() {
        use std::sync::{Arc, Barrier};

        let name = format!(
            r"\\.\pipe\anchor-vault-count-test-{}-{}",
            std::process::id(),
            now_millis()
        );
        assert_eq!(win_pipe::live_instance_count(&name), 0);
        let first = win_pipe::PipeHandle::create_server(&name).expect("first");
        assert_eq!(win_pipe::live_instance_count(&name), 1);
        let second = win_pipe::PipeHandle::create_server(&name).expect("second");
        assert_eq!(win_pipe::live_instance_count(&name), 2);
        drop(second);
        assert_eq!(win_pipe::live_instance_count(&name), 1);
        drop(first);
        assert_eq!(win_pipe::live_instance_count(&name), 0);

        let barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let barrier = Arc::clone(&barrier);
            let name = name.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..32 {
                    let pipe = win_pipe::PipeHandle::create_server(&name)
                        .expect("concurrent create");
                    std::thread::yield_now();
                    drop(pipe);
                }
            }));
        }
        for worker in workers {
            worker.join().expect("worker join");
        }
        assert_eq!(win_pipe::live_instance_count(&name), 0);
    }

    #[cfg(windows)]
    #[test]
    fn windows_desktop_single_instance_mutex_is_exclusive_and_released_on_drop() {
        assert!(single_instance::DESKTOP_SINGLE_INSTANCE_MUTEX.starts_with(r"Local\"));
        assert_eq!(single_instance::DESKTOP_WINDOW_TITLE, "Anchor Vault");
        let name = format!(
            r"Local\AnchorVault.Test.SingleInstance.{}.{}",
            std::process::id(),
            now_millis()
        );
        let first = single_instance::try_acquire_named(&name)
            .expect("create mutex")
            .expect("first claim");
        assert!(single_instance::is_running_named(&name));
        assert!(single_instance::try_acquire_named(&name)
            .expect("open existing")
            .is_none());
        drop(first);
        assert!(!single_instance::is_running_named(&name));
        let again = single_instance::try_acquire_named(&name)
            .expect("recreate")
            .expect("reclaim after drop");
        drop(again);
    }

    #[cfg(windows)]
    #[test]
    fn windows_desktop_single_instance_release_and_reacquire() {
        // 已有真实 GUI 实例在跑时 acquired==false，直接跳过，避免测试进程与真实实例互抢。
        if !single_instance::acquire_desktop_single_instance() {
            return;
        }
        assert!(single_instance::desktop_instance_running());
        single_instance::release_desktop_single_instance();
        assert!(!single_instance::is_running_named(
            single_instance::DESKTOP_SINGLE_INSTANCE_MUTEX
        ));
        assert!(single_instance::acquire_desktop_single_instance_with_retry(
            std::time::Duration::from_millis(500)
        ));
        single_instance::release_desktop_single_instance();
        assert!(!single_instance::desktop_instance_running());
    }

    #[test]
    fn adv17_process_chain_decision_accepts_same_exe_with_trusted_browser_parent() {
        let expected = r"C:\Program Files\Anchor Vault\anchor-vault.exe";
        for browser in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files\Arc\arc.exe",
        ] {
            assert!(verify_peer_chain_decision(expected, expected, browser, 4242, 1000).is_ok());
        }
        // 大小写 / 斜杠 / \\?\ 前缀规范化后仍判定同一路径
        assert!(verify_peer_chain_decision(
            expected,
            r"\\?\c:/program files/anchor vault/ANCHOR-VAULT.EXE",
            r"D:\Chrome\Chrome.EXE",
            4242,
            1000,
        )
        .is_ok());

        // 非法客户端进程链一律拒绝
        assert_eq!(
            verify_peer_chain_decision(
                expected,
                r"C:\Temp\evil\anchor-vault.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                4242,
                1000,
            ),
            Err("peer_exe_mismatch")
        );
        assert_eq!(
            verify_peer_chain_decision(expected, expected, r"C:\Windows\explorer.exe", 4242, 1000),
            Err("untrusted_parent_browser")
        );
        assert_eq!(
            verify_peer_chain_decision(
                expected,
                expected,
                r"C:\Windows\System32\powershell.exe",
                4242,
                1000,
            ),
            Err("untrusted_parent_browser")
        );
        assert_eq!(
            verify_peer_chain_decision(
                r"C:\Other\notepad.exe",
                r"C:\Other\notepad.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                4242,
                1000,
            ),
            Err("expected_exe_not_anchor_vault")
        );
        assert_eq!(
            verify_peer_chain_decision(expected, expected, r"C:\x\chrome.exe", 4242, 4242),
            Err("invalid_pid_chain")
        );
    }

    #[test]
    fn adv17_pair_secret_is_coldstore_encrypted_and_cache_zeroizes_on_lock() {
        use crate::core::storage::keys::VaultKeys;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_adv17_pair_test_{}_{}",
            std::process::id(),
            now_millis()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        assert!(load_bridge_pair_secret(&runtime).is_none());
        let status_before = get_browser_bridge_status(&runtime, Some(&dir));
        assert_eq!(status_before.paired, Some(false));
        assert!(status_before.pair_secret_once.is_none());

        let secret = rotate_bridge_pair_secret(&runtime)
            .unwrap()
            .expect("secret while unlocked");
        let secret_hex = crate::core::crypto::hex_encode(&secret[..]);
        assert_eq!(secret_hex.len(), 64);

        // 仅 _meta 存 cold_blob_id（64-hex）；冷块文件加密，不含 32B 原始密钥明文
        let (blob_id, blob_present_and_encrypted, meta_count) = runtime
            .with_session(|session| {
                let blob_id: String = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT value FROM _meta WHERE key = 'browser_bridge_pair_blob_id';",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                let path = session.cold.path_for(&blob_id);
                let bytes = std::fs::read(&path).unwrap();
                let has_raw_secret = bytes.windows(32).any(|w| w == &secret[..]);
                let meta_count: i64 = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM _meta WHERE key LIKE '%pair%';",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                Ok::<_, IpcError>((blob_id, path.is_file() && !has_raw_secret, meta_count))
            })
            .unwrap();
        assert_eq!(blob_id.len(), 64);
        assert!(blob_present_and_encrypted, "cold blob must be present + encrypted");
        assert_eq!(meta_count, 1, "only cold_blob_id pointer stored in _meta");
        assert!(!blob_id.contains(&secret_hex));

        let cached = load_bridge_pair_secret(&runtime).expect("cached secret");
        assert_eq!(&cached[..], &secret[..]);
        let status = get_browser_bridge_status(&runtime, Some(&dir));
        assert_eq!(status.paired, Some(true));
        assert!(status.pair_secret_once.is_none(), "status must never echo secret");

        // 锁屏：配对密钥缓存同步清零，状态不再声称 paired
        runtime.lock();
        assert!(load_bridge_pair_secret(&runtime).is_none());
        let status_locked = get_browser_bridge_status(&runtime, Some(&dir));
        assert_eq!(status_locked.paired, Some(false));
        assert!(status_locked.pair_secret_once.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn adv17_windows_named_pipe_unpaired_forbidden_and_hmac_auth_flow() {
        use crate::core::native_messaging::{decode_native_frame, run_bridge_host_loop};
        use crate::core::storage::keys::VaultKeys;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_adv17_pipe_test_{}_{}",
            std::process::id(),
            now_millis()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let secret = rotate_bridge_pair_secret(&runtime).unwrap().expect("secret");
        let pipe_name = format!(
            r"\\.\pipe\anchor-vault-adv17-test-{}-{}",
            std::process::id(),
            now_millis()
        );
        let server_pipe =
            win_pipe::PipeHandle::create_first_server(&pipe_name).expect("create test pipe");

        std::thread::scope(|scope| {
            let srv = scope.spawn(|| {
                server_pipe.wait_client().expect("client connect");
                let provider =
                    crate::core::native_messaging::VaultRuntimeNativeProvider::new(&runtime);
                let mut r = &server_pipe;
                let mut w = &server_pipe;
                run_bridge_host_loop(&mut r, &mut w, &provider)
            });
            let client = win_pipe::PipeHandle::open_client(&pipe_name).expect("open client");
            let mut cw = &client;
            let mut cr = &client;
            let mut call = |req: serde_json::Value| -> serde_json::Value {
                let frame = encode_native_frame(&req).unwrap();
                cw.write_all(&frame).unwrap();
                cw.flush().unwrap();
                let mut hdr = [0u8; 4];
                cr.read_exact(&mut hdr).unwrap();
                let len = u32::from_le_bytes(hdr) as usize;
                let mut buf = vec![0u8; 4 + len];
                buf[..4].copy_from_slice(&hdr);
                cr.read_exact(&mut buf[4..]).unwrap();
                decode_native_frame(&buf).unwrap()
            };

            // 1) 同用户未配对进程直连：敏感指令 100% Forbidden(UNAUTHENTICATED) 且零密料
            for req in [
                serde_json::json!({ "op": "query_domain", "version": 1, "domain": "app.example.com" }),
                serde_json::json!({ "op": "request_fill", "version": 1, "entity_id": "ent_1", "domain": "app.example.com" }),
                serde_json::json!({ "op": "poll_autofill", "version": 1, "domain": "app.example.com" }),
                serde_json::json!({ "op": "page_probe", "version": 1, "page_nonce": "probe-unauth", "actual_url": "https://app.example.com", "actual_host": "app.example.com", "is_https": true, "is_top_frame": true }),
            ] {
                let r = call(req);
                assert_eq!(r["ok"], false);
                assert_eq!(r["error"]["code"], "forbidden");
                assert_eq!(r["error"]["detail"], "NATIVE_BRIDGE_UNAUTHENTICATED");
            }

            // 2) 错误 HMAC 被拒并销毁挑战；旧挑战不可重放
            let ch = call(serde_json::json!({ "op": "auth_challenge", "version": 1 }));
            assert_eq!(ch["ok"], true);
            let nonce = ch["nonce"].as_str().expect("challenge nonce").to_string();
            assert_eq!(nonce.len(), 64);
            let bad = call(serde_json::json!({ "op": "auth_verify", "version": 1, "proof": "a".repeat(64) }));
            assert_eq!(bad["ok"], false);
            let proof = crate::core::crypto::hmac_sha256_hex(&secret, nonce.as_bytes());
            let replay = call(serde_json::json!({ "op": "auth_verify", "version": 1, "proof": proof }));
            assert_eq!(replay["ok"], false);

            // 3) 合法 auth_challenge -> auth_verify (HMAC-SHA256) 通过后放行
            let ch2 = call(serde_json::json!({ "op": "auth_challenge", "version": 1 }));
            let nonce2 = ch2["nonce"].as_str().expect("nonce2").to_string();
            let proof2 = crate::core::crypto::hmac_sha256_hex(&secret, nonce2.as_bytes());
            let ok = call(serde_json::json!({ "op": "auth_verify", "version": 1, "proof": proof2 }));
            assert_eq!(ok["ok"], true);
            assert_eq!(ok["status"], "authenticated");
            let q2 = call(serde_json::json!({ "op": "query_domain", "version": 1, "domain": "app.example.com" }));
            assert_eq!(q2["ok"], true);
            assert_eq!(q2["items"].as_array().unwrap().len(), 0);

            drop(client);
            let count = srv.join().expect("server join").expect("loop result");
            assert_eq!(count, 10);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn adv17_windows_forward_stdio_reuses_single_persistent_connection() {
        use crate::core::native_messaging::run_bridge_host_loop;
        use crate::core::storage::keys::VaultKeys;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_adv17_fwd_test_{}_{}",
            std::process::id(),
            now_millis()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let _ = rotate_bridge_pair_secret(&runtime).unwrap().expect("secret");
        let pipe_name = format!(
            r"\\.\pipe\anchor-vault-adv17-fwd-{}-{}",
            std::process::id(),
            now_millis()
        );
        let server_pipe = win_pipe::PipeHandle::create_first_server(&pipe_name).unwrap();
        let mut input = Vec::new();
        input.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "ping", "version": 1, "req_id": "r1" })).unwrap(),
        );
        input.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "status_probe", "version": 1, "req_id": "r2" })).unwrap(),
        );
        input.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "auth_challenge", "version": 1, "req_id": "r3" })).unwrap(),
        );
        let mut out = Vec::new();
        std::thread::scope(|scope| {
            let srv = scope.spawn(|| {
                server_pipe.wait_client().expect("connect");
                let provider =
                    crate::core::native_messaging::VaultRuntimeNativeProvider::new(&runtime);
                let mut r = &server_pipe;
                let mut w = &server_pipe;
                run_bridge_host_loop(&mut r, &mut w, &provider)
            });
            let mut reader = Cursor::new(input);
            let n = forward_stdio_to_live_desktop_or_offline(&mut reader, &mut out, Some(&pipe_name))
                .unwrap();
            assert_eq!(n, 3);
            let count = srv.join().unwrap().unwrap();
            assert_eq!(count, 3);
        });
        let mut cur = Cursor::new(out);
        let mut ops = std::collections::HashMap::new();
        for _ in 0..3 {
            let v = read_native_frame(&mut cur).unwrap();
            ops.insert(v["req_id"].as_str().unwrap().to_string(), v);
        }
        assert_eq!(ops["r1"]["ok"], true);
        assert_eq!(ops["r2"]["status"], "ready");
        assert_eq!(ops["r3"]["ok"], true);
        assert_eq!(ops["r3"]["nonce"].as_str().map(str::len), Some(64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn g05_rejection_frame_is_forbidden_unauthenticated_with_zero_secret_leak() {
        let frame = unauthenticated_rejection_frame();
        assert!(!frame.is_empty());
        let mut cursor = Cursor::new(frame);
        let value = read_native_frame(&mut cursor).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "forbidden");
        assert_eq!(value["error"]["detail"], "NATIVE_BRIDGE_UNAUTHENTICATED");
        assert!(value.get("items").is_none());
        assert!(value.get("fill").is_none());
        assert!(value.get("autofill").is_none());
    }

    #[test]
    fn g05_rejected_peer_receives_explicit_forbidden_frame_after_request() {
        let request = encode_native_frame(&serde_json::json!({
            "op": "query_domain",
            "version": 1,
            "domain": "app.example.com"
        }))
        .unwrap();
        let mut reader = Cursor::new(request);
        let mut out: Vec<u8> = Vec::new();
        serve_rejected_peer(&mut reader, &mut out);
        assert!(!out.is_empty(), "拒连响应不得为 0 字节");
        let mut cur = Cursor::new(out);
        let value = read_native_frame(&mut cur).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "forbidden");
        assert_eq!(value["error"]["detail"], "NATIVE_BRIDGE_UNAUTHENTICATED");
        assert!(value.get("items").is_none());
        assert!(value.get("fill").is_none());
        assert!(value.get("autofill").is_none());
    }
}
