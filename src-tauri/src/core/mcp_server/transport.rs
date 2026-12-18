//! Slice R4-5 · 外向 MCP Server 本地 OS IPC 传输监听层（Windows Named Pipe / Unix Domain Socket）。
//!
//! 安全边界：
//! - 纯本机 OS IPC，零 TCP/UDP/HTTP/SSE 端口监听，零新增网络白名单出口；
//! - Windows 使用 `CreateNamedPipeW` + `PIPE_REJECT_REMOTE_CLIENTS`，拒绝一切远程 SMB 管道连接；
//! - 非 Windows 使用 `0o600` 权限的 Unix Domain Socket；
//! - 默认关闭，仅在 `vault_mcp_set_enabled(true)` 时拉起后台监听线程；
//! - `vault_mcp_set_enabled(false)` 与 `lock_and_emit` 同步置停服标志并触发本地空连接唤醒阻塞的 `ConnectNamedPipe`，
//!   确保监听线程快速安全退出且零句柄泄漏。

use std::io::BufReader;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use crate::core::mcp_server::protocol::{run_mcp_stdio_loop, McpVaultProvider};
use crate::core::mcp_server::McpHostManager;
use crate::ipc::{CreateStagingProposalRequest, IpcError, McpPendingAuthDto};
use serde_json::Value;
use zeroize::Zeroizing;

pub const DEFAULT_MCP_WINDOWS_PIPE: &str = r"\\.\pipe\anchor-vault-mcp";
const MAX_CONCURRENT_MCP_CLIENTS: usize = 16;

pub fn default_mcp_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_MCP_WINDOWS_PIPE.to_string()
    }
    #[cfg(not(windows))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return format!("{}/anchor-vault-mcp.sock", trimmed.trim_end_matches('/'));
            }
        }
        format!("/tmp/anchor-vault-mcp-{}.sock", std::process::id())
    }
}

/// 持有静态全局或独立测试用 `McpHostManager` 的轻量引用。
#[derive(Clone)]
pub enum McpManagerRef {
    Static(&'static McpHostManager),
    #[cfg(test)]
    Shared(Arc<McpHostManager>),
}

impl std::ops::Deref for McpManagerRef {
    type Target = McpHostManager;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Static(mgr) => mgr,
            #[cfg(test)]
            Self::Shared(mgr) => mgr.as_ref(),
        }
    }
}

struct SharedMcpVaultProvider(Arc<dyn McpVaultProvider + Send + Sync>);

impl McpVaultProvider for SharedMcpVaultProvider {
    fn is_unlocked(&self) -> bool {
        self.0.is_unlocked()
    }

    fn assert_not_full_masking(&self) -> Result<(), IpcError> {
        self.0.assert_not_full_masking()
    }

    fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError> {
        self.0.list_entities_summary(limit)
    }

    fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
        self.0.get_entity_metadata(entity_id)
    }

    fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
        self.0.check_risk_propagation(entity_id)
    }

    fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, IpcError> {
        self.0.propose_change(request)
    }

    fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError> {
        self.0.resolve_entity_label_for_blind_handle(entity_id)
    }

    fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
        self.0.active_mail_otps()
    }

    fn on_auth_requested(&self, pending: &McpPendingAuthDto) {
        self.0.on_auth_requested(pending);
    }

    fn vault_overview(&self) -> Result<Value, IpcError> {
        self.0.vault_overview()
    }

    fn env_bindings_summary(&self) -> Result<Value, IpcError> {
        self.0.env_bindings_summary()
    }

    fn resolve_secret_for_blind_exec(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
    ) -> Result<Zeroizing<String>, IpcError> {
        self.0.resolve_secret_for_blind_exec(entity_id, secret_kind)
    }

    fn resolve_secret_for_blind_exec_for_client(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
        client_id: Option<&str>,
    ) -> Result<Zeroizing<String>, IpcError> {
        self.0
            .resolve_secret_for_blind_exec_for_client(entity_id, secret_kind, client_id)
    }

    fn resolve_secret_and_domains_for_http(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
    ) -> Result<(Zeroizing<String>, Vec<String>), IpcError> {
        self.0
            .resolve_secret_and_domains_for_http(entity_id, secret_kind)
    }

    fn derive_ephemeral_totp(&self, entity_id: &str, now_ms: i64) -> Result<Value, IpcError> {
        self.0.derive_ephemeral_totp(entity_id, now_ms)
    }

    fn register_prepare(
        &self,
        manager: &McpHostManager,
        input: crate::core::mcp_server::register_session::RegisterPrepareInput<'_>,
    ) -> Result<Value, IpcError> {
        self.0.register_prepare(manager, input)
    }

    fn register_wait_otp(
        &self,
        manager: &McpHostManager,
        client_id: &str,
        session_id: &str,
        burn_on_miss: bool,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        self.0
            .register_wait_otp(manager, client_id, session_id, burn_on_miss, now_ms)
    }

    fn register_backfill(
        &self,
        manager: &McpHostManager,
        input: crate::core::mcp_server::register_session::RegisterBackfillInput<'_>,
    ) -> Result<Value, IpcError> {
        self.0.register_backfill(manager, input)
    }

    fn register_abort(
        &self,
        manager: &McpHostManager,
        client_id: &str,
        session_id: &str,
    ) -> Result<Value, IpcError> {
        self.0.register_abort(manager, client_id, session_id)
    }

    fn vault_query(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        self.0.vault_query(args, now_ms)
    }

    fn vault_query_scoped(
        &self,
        args: &Value,
        boundary: Option<&super::McpSessionBoundary>,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        self.0.vault_query_scoped(args, boundary, now_ms)
    }

    fn vault_scan(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        self.0.vault_scan(args, now_ms)
    }

    fn vault_probe(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        self.0.vault_probe(args, now_ms)
    }

    fn vault_stage(&self, args: &Value) -> Result<Value, IpcError> {
        self.0.vault_stage(args)
    }

    fn vault_compile(&self, args: &Value) -> Result<Value, IpcError> {
        self.0.vault_compile(args)
    }

    fn control_provider(
        &self,
        profile: crate::ipc::McpClientProfile,
        args: &Value,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        self.0.control_provider(profile, args, now_ms)
    }

    fn prepare_browser_autofill(
        &self,
        client_id: &str,
        client_name: &str,
        args: &Value,
        boundary: Option<&super::McpSessionBoundary>,
    ) -> Result<
        (
            crate::core::agentic_autofill::AgenticAutofillApprovalDto,
            std::sync::mpsc::Receiver<
                Result<crate::core::agentic_autofill::AgenticAutofillResultDto, IpcError>,
            >,
        ),
        IpcError,
    > {
        self.0
            .prepare_browser_autofill(client_id, client_name, args, boundary)
    }

    fn on_browser_autofill_requested(
        &self,
        approval: &crate::core::agentic_autofill::AgenticAutofillApprovalDto,
    ) {
        self.0.on_browser_autofill_requested(approval);
    }

    fn cancel_browser_autofill(&self, request_id: &str, reason: &str) {
        self.0.cancel_browser_autofill(request_id, reason);
    }
}

struct TransportState {
    endpoint: String,
    worker: Option<JoinHandle<()>>,
}

pub struct McpTransportServer {
    running: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    state: Mutex<Option<TransportState>>,
}

impl McpTransportServer {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            state: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn endpoint(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.endpoint.clone())
    }

    pub fn start_with_endpoint(
        &self,
        endpoint: String,
        manager: McpManagerRef,
        provider: Arc<dyn McpVaultProvider + Send + Sync>,
    ) -> Result<String, IpcError> {
        let trimmed = endpoint.trim().to_string();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("MCP 本地传输端点不能为空"));
        }

        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.running.load(Ordering::SeqCst) {
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.endpoint.clone());
            }
        }

        self.running.store(true, Ordering::SeqCst);
        let running = Arc::clone(&self.running);
        let active_connections = Arc::clone(&self.active_connections);
        let endpoint_for_thread = trimmed.clone();

        // 在后台线程启动前先完成首个监听器就绪握手，确保返回 Ok 时端点已可连。
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();

        let worker = thread::Builder::new()
            .name("anchor-mcp-transport".to_string())
            .spawn(move || {
                run_transport_loop(
                    endpoint_for_thread,
                    running,
                    active_connections,
                    manager,
                    provider,
                    ready_tx,
                );
            })
            .map_err(|e| {
                self.running.store(false, Ordering::SeqCst);
                IpcError::new(
                    crate::ipc::IpcErrorCode::Internal,
                    format!("启动 MCP 本地监听线程失败: {e}"),
                )
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                *guard = Some(TransportState {
                    endpoint: trimmed.clone(),
                    worker: Some(worker),
                });
                Ok(trimmed)
            }
            Ok(Err(msg)) => {
                self.running.store(false, Ordering::SeqCst);
                let _ = worker.join();
                Err(IpcError::new(
                    crate::ipc::IpcErrorCode::Internal,
                    format!("MCP 本地端点绑定失败: {msg}"),
                ))
            }
            Err(_) => {
                self.running.store(false, Ordering::SeqCst);
                let _ = worker.join();
                Err(IpcError::new(
                    crate::ipc::IpcErrorCode::Internal,
                    "MCP 本地监听线程启动意外中止",
                ))
            }
        }
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        let taken = {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            guard.take()
        };
        if let Some(mut st) = taken {
            wake_listener(&st.endpoint);
            if let Some(handle) = st.worker.take() {
                let _ = handle.join();
            }
            #[cfg(not(windows))]
            {
                let _ = std::fs::remove_file(&st.endpoint);
            }
        }
    }
}

impl Drop for McpTransportServer {
    fn drop(&mut self) {
        self.stop();
    }
}

static GLOBAL_MCP_TRANSPORT: OnceLock<McpTransportServer> = OnceLock::new();

pub fn global_mcp_transport() -> &'static McpTransportServer {
    GLOBAL_MCP_TRANSPORT.get_or_init(McpTransportServer::new)
}

pub fn stop_global_mcp_transport() {
    if let Some(server) = GLOBAL_MCP_TRANSPORT.get() {
        server.stop();
    }
}

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(windows)]
mod win_pipe {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    pub type Handle = isize;
    pub const INVALID_HANDLE_VALUE: Handle = -1;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const PIPE_BUF_SIZE: u32 = 65_536;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_NO_DATA: u32 = 232;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut std::ffi::c_void,
        ) -> Handle;
        fn ConnectNamedPipe(
            h_named_pipe: Handle,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: Handle) -> i32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn GetLastError() -> u32;
    }

    fn encode_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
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

    pub(super) fn server_open_mode(first_instance: bool) -> u32 {
        if first_instance {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX
        }
    }

    pub struct PipeHandle(Handle, String);

    // SAFETY: Windows HANDLE 可跨线程移交所有权；单个连接仅由单线程同步请求-响应访问。
    unsafe impl Send for PipeHandle {}

    impl PipeHandle {
        pub fn create_server(pipe_name: &str) -> io::Result<Self> {
            Self::create_server_inner(pipe_name, false)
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
            let mut security =
                crate::core::native_bridge::pipe_security::PipeSecurity::new()?;
            let h = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    server_open_mode(first_instance),
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_BUF_SIZE,
                    PIPE_BUF_SIZE,
                    0,
                    security.as_mut_ptr(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return Err(io::Error::last_os_error());
            }
            *counts.entry(pipe_name.to_string()).or_insert(0) += 1;
            Ok(Self(h, pipe_name.to_string()))
        }

        pub fn connect(&self) -> io::Result<()> {
            let ok = unsafe { ConnectNamedPipe(self.0, ptr::null_mut()) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(());
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        pub fn disconnect(&self) {
            unsafe {
                let _ = FlushFileBuffers(self.0);
                let _ = DisconnectNamedPipe(self.0);
            }
        }

        pub fn open_client(pipe_name: &str) -> io::Result<Self> {
            let wide = encode_wide(pipe_name);
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    0,
                )
            };
            if h == INVALID_HANDLE_VALUE || h == 0 {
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
            let mut read_bytes: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut read_bytes,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(read_bytes as usize)
        }
    }

    impl Write for &PipeHandle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.0,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            let ok = unsafe { FlushFileBuffers(self.0) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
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
            if self.0 != INVALID_HANDLE_VALUE && self.0 != 0 {
                unsafe {
                    let _ = CloseHandle(self.0 as *mut std::ffi::c_void);
                }
            }
            drop(counts_guard);
        }
    }
}

#[cfg(windows)]
fn wake_listener(endpoint: &str) {
    let _ = win_pipe::PipeHandle::open_client(endpoint);
}

#[cfg(not(windows))]
fn wake_listener(endpoint: &str) {
    let _ = std::os::unix::net::UnixStream::connect(endpoint);
}

#[cfg(windows)]
fn run_transport_loop(
    endpoint: String,
    running: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    manager: McpManagerRef,
    provider: Arc<dyn McpVaultProvider + Send + Sync>,
    ready_tx: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let first_pipe = match win_pipe::PipeHandle::create_server(&endpoint) {
        Ok(p) => {
            let _ = ready_tx.send(Ok(()));
            p
        }
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            running.store(false, Ordering::SeqCst);
            return;
        }
    };

    let mut next_pipe = Some(first_pipe);
    while running.load(Ordering::SeqCst) {
        let pipe = match next_pipe.take() {
            Some(p) => p,
            None => match win_pipe::PipeHandle::create_server(&endpoint) {
                Ok(p) => p,
                Err(_) => {
                    thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
            },
        };

        if pipe.connect().is_err() {
            continue;
        }
        if !running.load(Ordering::SeqCst) {
            pipe.disconnect();
            break;
        }

        if active_connections.load(Ordering::SeqCst) >= MAX_CONCURRENT_MCP_CLIENTS {
            pipe.disconnect();
            continue;
        }

        active_connections.fetch_add(1, Ordering::SeqCst);
        let active_guard = ActiveConnectionGuard(Arc::clone(&active_connections));
        let mgr_clone = manager.clone();
        let prov_clone = Arc::clone(&provider);

        let _ = thread::Builder::new()
            .name("anchor-mcp-client".to_string())
            .spawn(move || {
                let _guard = active_guard;
                let shared_prov = SharedMcpVaultProvider(prov_clone);
                let mut reader = BufReader::new(&pipe);
                let mut writer = &pipe;
                let _ = run_mcp_stdio_loop(&mut reader, &mut writer, &mgr_clone, &shared_prov);
                pipe.disconnect();
            });
    }
}

#[cfg(not(windows))]
fn run_transport_loop(
    endpoint: String,
    running: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    manager: McpManagerRef,
    provider: Arc<dyn McpVaultProvider + Send + Sync>,
    ready_tx: std::sync::mpsc::Sender<Result<(), String>>,
) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = std::fs::remove_file(&endpoint);
    let listener = match UnixListener::bind(&endpoint) {
        Ok(l) => l,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            running.store(false, Ordering::SeqCst);
            return;
        }
    };
    if let Err(e) = std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&endpoint);
        let _ = ready_tx.send(Err(e.to_string()));
        running.store(false, Ordering::SeqCst);
        return;
    }
    let _ = ready_tx.send(Ok(()));

    for stream_res in listener.incoming() {
        if !running.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = stream_res else {
            continue;
        };
        if active_connections.load(Ordering::SeqCst) >= MAX_CONCURRENT_MCP_CLIENTS {
            drop(stream);
            continue;
        }
        let Ok(writer_stream) = stream.try_clone() else {
            continue;
        };
        active_connections.fetch_add(1, Ordering::SeqCst);
        let active_guard = ActiveConnectionGuard(Arc::clone(&active_connections));
        let mgr_clone = manager.clone();
        let prov_clone = Arc::clone(&provider);
        let _ = thread::Builder::new()
            .name("anchor-mcp-client".to_string())
            .spawn(move || {
                let _guard = active_guard;
                let shared_prov = SharedMcpVaultProvider(prov_clone);
                let mut reader = BufReader::new(stream);
                let mut writer = writer_stream;
                let _ = run_mcp_stdio_loop(&mut reader, &mut writer, &mgr_clone, &shared_prov);
            });
    }

    let _ = std::fs::remove_file(&endpoint);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read, Write};
    use serde_json::json;

    struct MockProvider;

    impl McpVaultProvider for MockProvider {
        fn is_unlocked(&self) -> bool {
            true
        }
        fn assert_not_full_masking(&self) -> Result<(), IpcError> {
            Ok(())
        }
        fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> {
            Ok(json!({
                "items": [{
                    "id": "ent-prod-01",
                    "entity_type": "service",
                    "display_name": "Prod AWS",
                    "tags": ["cloud"],
                    "lifecycle_status": "active",
                    "updated_at": 1_700_000_000_000i64
                }]
            }))
        }
        fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
            Ok(json!({ "id": entity_id, "display_name": "Prod AWS" }))
        }
        fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
            Ok(json!({ "entity_id": entity_id, "impacted_count": 0 }))
        }
        fn propose_change(&self, _req: CreateStagingProposalRequest) -> Result<Value, IpcError> {
            Ok(json!({ "proposal_id": "prop-1", "status": "pending" }))
        }
        fn resolve_entity_label_for_blind_handle(&self, _entity_id: &str) -> Result<String, IpcError> {
            Ok("Prod AWS".to_string())
        }
        fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
            vec![]
        }
    }

    #[cfg(windows)]
    fn open_test_client(endpoint: &str) -> (BufReader<Box<dyn Read>>, Box<dyn Write>) {
        // 使用 Box + Arc<PipeHandle> 不必跨线程；测试中直接按顺序 send/recv。
        let pipe = Arc::new(win_pipe::PipeHandle::open_client(endpoint).expect("connect test pipe"));
        struct ArcPipe(Arc<win_pipe::PipeHandle>);
        impl Read for ArcPipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let mut r: &win_pipe::PipeHandle = &self.0;
                r.read(buf)
            }
        }
        impl Write for ArcPipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let mut w: &win_pipe::PipeHandle = &self.0;
                w.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                let mut w: &win_pipe::PipeHandle = &self.0;
                w.flush()
            }
        }
        let r = BufReader::new(Box::new(ArcPipe(Arc::clone(&pipe))) as Box<dyn Read>);
        let w = Box::new(ArcPipe(pipe)) as Box<dyn Write>;
        (r, w)
    }

    #[cfg(not(windows))]
    fn open_test_client(endpoint: &str) -> (BufReader<Box<dyn Read>>, Box<dyn Write>) {
        let s = std::os::unix::net::UnixStream::connect(endpoint).expect("connect test sock");
        let w = s.try_clone().expect("clone sock");
        (
            BufReader::new(Box::new(s) as Box<dyn Read>),
            Box::new(w) as Box<dyn Write>,
        )
    }

    #[test]
    fn mcp_transport_named_pipe_end_to_end_and_clean_stop() {
        let now_ms = crate::mail::parser::now_millis();
        let manager = Arc::new(McpHostManager::new());
        let (_, token) = manager
            .add_whitelisted_client("claude-desktop", "Claude Desktop", now_ms)
            .expect("whitelist client");

        let captured_hooks: Arc<Mutex<Vec<McpPendingAuthDto>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_hooks);
        manager.set_auth_requested_hook(Some(Arc::new(move |pending| {
            captured_clone.lock().unwrap().push(pending.clone());
        })));
        manager.set_enabled(true, now_ms);

        let unique = format!(
            "{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        #[cfg(windows)]
        let endpoint = format!(r"\\.\pipe\anchor-vault-mcp-test-{unique}");
        #[cfg(not(windows))]
        let endpoint = format!("/tmp/anchor-vault-mcp-test-{unique}.sock");

        let server = McpTransportServer::new();
        let bound = server
            .start_with_endpoint(
                endpoint.clone(),
                McpManagerRef::Shared(Arc::clone(&manager)),
                Arc::new(MockProvider),
            )
            .expect("start transport");
        assert_eq!(bound, endpoint);
        assert!(server.is_running());

        {
            let (mut reader, mut writer) = open_test_client(&endpoint);

            let send_recv = |writer: &mut Box<dyn Write>,
                             reader: &mut BufReader<Box<dyn Read>>,
                             req: Value|
             -> Value {
                writeln!(writer, "{}", req).expect("write jsonrpc");
                writer.flush().expect("flush");
                let mut line = String::new();
                let n = reader.read_line(&mut line).expect("read jsonrpc");
                assert!(n > 0, "expected response line");
                serde_json::from_str(&line).expect("parse jsonrpc response")
            };

            // 1. initialize
            let init_resp = send_recv(
                &mut writer,
                &mut reader,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "client_id": "claude-desktop",
                        "handshake_token": token.as_str()
                    }
                }),
            );
            assert!(init_resp.get("error").is_none(), "init error: {init_resp}");
            assert_eq!(
                init_resp["result"]["protocolVersion"],
                crate::core::mcp_server::protocol::MCP_PROTOCOL_VERSION
            );

            // 2. tools/list — 严格 5 工具白名单
            let list_resp = send_recv(
                &mut writer,
                &mut reader,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                }),
            );
            let tools = list_resp["result"]["tools"].as_array().expect("tools array");
            let names: Vec<&str> = tools
                .iter()
                .filter_map(|t| t["name"].as_str())
                .collect();
            assert_eq!(
                names,
                vec![
                    "vault.list_entities_summary",
                    "vault.get_entity_metadata",
                    "vault.check_risk_propagation",
                    "vault.propose_change",
                    "vault.request_blind_handle",
                    "vault.query",
                    "vault.compile",
                    "vault.scan",
                    "vault.probe",
                    "vault.stage",
                    "exec.cli",
                    "exec.http",
                    "auth.ephemeral",
                    "control.lease",
                    "vault.browser_autofill",
                    "policy.query",
                    "control.provider",
                    "control.capabilities",
                ]
            );

            // 3. vault.list_entities_summary
            let sum_resp = send_recv(
                &mut writer,
                &mut reader,
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "vault.list_entities_summary",
                        "arguments": { "limit": 10 }
                    }
                }),
            );
            assert!(sum_resp.get("error").is_none(), "summary error: {sum_resp}");
            assert!(
                sum_resp["result"].to_string().contains("ent-prod-01"),
                "unexpected summary response: {sum_resp}"
            );

            // 4. vault.request_blind_handle -> 触发实时 auth_requested_hook
            let blind_resp = send_recv(
                &mut writer,
                &mut reader,
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "vault.request_blind_handle",
                        "arguments": {
                            "entity_id": "ent-prod-01",
                            "secret_kind": "api_key",
                            "env_var_name": "AWS_SECRET_KEY",
                            "allowed_program": "aws",
                            "action_summary": "Deploy lambda"
                        }
                    }
                }),
            );
            assert!(blind_resp.get("error").is_none(), "blind req error: {blind_resp}");
            let hooks = captured_hooks.lock().unwrap();
            assert_eq!(hooks.len(), 1, "auth_requested_hook should fire once");
            assert_eq!(hooks[0].client_id, "claude-desktop");
            assert_eq!(hooks[0].target_entity_label, "Prod AWS");
            drop(hooks);

            // 5. mail_messages 零权限硬墙拒绝
            let mail_resp = send_recv(
                &mut writer,
                &mut reader,
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "mail_messages",
                        "arguments": {}
                    }
                }),
            );
            assert!(mail_resp.get("error").is_some(), "mail_messages must be rejected");
        }

        // 6. 关闭监听并验证线程干净退出
        manager.stop(now_ms);
        server.stop();
        assert!(!server.is_running());
        assert!(server.endpoint().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn mcp_pipe_first_instance_claim_rejects_squatters_and_allows_same_server_followups() {
        assert_eq!(win_pipe::server_open_mode(true), 0x0008_0003);
        assert_eq!(win_pipe::server_open_mode(false), 0x0000_0003);
        let name = format!(
            r"\\.\pipe\anchor-vault-mcp-sec-test-{}-{}",
            std::process::id(),
            crate::mail::parser::now_millis()
        );
        let first = win_pipe::PipeHandle::create_first_server(&name).expect("first claim");
        let duplicate = win_pipe::PipeHandle::create_first_server(&name)
            .err()
            .expect("duplicate first-instance claim must be rejected");
        assert_eq!(duplicate.raw_os_error(), Some(5));
        let next = win_pipe::PipeHandle::create_server(&name)
            .expect("same server follow-up instance");
        drop(next);
        drop(first);
        let reclaimed =
            win_pipe::PipeHandle::create_first_server(&name).expect("reclaim after close");
        drop(reclaimed);
    }

    #[cfg(windows)]
    #[test]
    fn mcp_pipe_live_instance_count_tracks_and_serializes_create_drop() {
        use std::sync::{Arc, Barrier};

        let name = format!(
            r"\\.\pipe\anchor-vault-mcp-count-test-{}-{}",
            std::process::id(),
            crate::mail::parser::now_millis()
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
}
