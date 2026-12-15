//! Slice R4-5 · `anchor-mcp-bridge` 独立 stdio <-> Named Pipe / Unix Socket 透明桥接 CLI。
//!
//! 供 Claude Desktop / Cursor / OpenCode 等本地 MCP 客户端在 `mcp.json` 中直接启动：
//! ```json
//! {
//!   "mcpServers": {
//!     "anchor-vault": {
//!       "command": "anchor-mcp-bridge",
//!       "args": ["--stdio"]
//!     }
//!   }
//! }
//! ```
//!
//! 安全边界：
//! - 零网络库、零额外第三方依赖、零本地磁盘密钥缓存；
//! - 仅将本机 `stdin` / `stdout` 的 NDJSON 行透明双向转发至 Anchor Vault 本地 Named Pipe / Unix Socket；
//! - 若宿主未启动或处于锁屏状态，立即向 `stderr` 输出清晰提示并以非零状态码退出，绝不静默挂死。

use std::io::{self, BufRead, BufReader, Write};
use std::process::ExitCode;

use serde_json::{json, Value};

const ENV_CLIENT_ID: &str = "ANCHOR_MCP_CLIENT_ID";
const ENV_HANDSHAKE_TOKEN: &str = "ANCHOR_MCP_HANDSHAKE_TOKEN";

#[cfg(windows)]
const DEFAULT_ENDPOINT: &str = r"\\.\pipe\anchor-vault-mcp";

#[derive(Debug, Clone, PartialEq, Eq)]
struct BridgeConfig {
    endpoint: String,
    client_id: Option<String>,
    handshake_token: Option<String>,
    doctor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorReport {
    endpoint: String,
    client_id: String,
    client_name: String,
    profile: String,
    tools_count: usize,
}

fn default_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_ENDPOINT.to_string()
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

fn print_usage() {
    eprintln!(
        "anchor-mcp-bridge — Anchor Vault local MCP stdio bridge\n\
         Usage:\n\
           anchor-mcp-bridge [--stdio] [--endpoint <pipe-or-socket-path>] [--client-id <id>] [--token-env <ENV_NAME>]\n\
           anchor-mcp-bridge --doctor [--endpoint <pipe-or-socket-path>] [--client-id <id>] [--token-env <ENV_NAME>]\n\
         Environment:\n\
           {ENV_CLIENT_ID}         Whitelisted MCP client ID (overridden by --client-id)\n\
           {ENV_HANDSHAKE_TOKEN}   One-time handshake token (overridden by --token-env)\n\
         Default endpoint: {}",
        default_endpoint()
    );
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_args() -> Result<Option<BridgeConfig>, String> {
    parse_args_from(std::env::args().skip(1), non_empty_env)
}

fn parse_args_from<I, F>(args_iter: I, env_lookup: F) -> Result<Option<BridgeConfig>, String>
where
    I: IntoIterator<Item = String>,
    F: Fn(&str) -> Option<String>,
{
    let mut args = args_iter.into_iter();
    let mut endpoint: Option<String> = None;
    let mut client_id: Option<String> = None;
    let mut token_env_name: String = ENV_HANDSHAKE_TOKEN.to_string();
    let mut doctor = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => {}
            "--doctor" => {
                doctor = true;
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--endpoint" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --endpoint".to_string())?;
                if val.trim().is_empty() {
                    return Err("--endpoint cannot be empty".to_string());
                }
                endpoint = Some(val);
            }
            "--client-id" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --client-id".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--client-id cannot be empty".to_string());
                }
                client_id = Some(trimmed.to_string());
            }
            "--token-env" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --token-env".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--token-env cannot be empty".to_string());
                }
                token_env_name = trimmed.to_string();
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    let resolved_client_id = client_id.or_else(|| env_lookup(ENV_CLIENT_ID));
    let resolved_token = env_lookup(&token_env_name);

    Ok(Some(BridgeConfig {
        endpoint: endpoint.unwrap_or_else(default_endpoint),
        client_id: resolved_client_id,
        handshake_token: resolved_token,
        doctor,
    }))
}

/// 拦截客户端发出的标准 `initialize` JSON-RPC 帧；若 `params.client_id` / `params.handshake_token` 缺失，则透明注入后转发。
fn inject_initialize_auth(
    raw_line: &str,
    client_id: Option<&str>,
    handshake_token: Option<&str>,
) -> String {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return raw_line.to_string();
    }
    let Ok(mut val) = serde_json::from_str::<Value>(trimmed) else {
        return raw_line.to_string();
    };
    let is_initialize = val
        .get("method")
        .and_then(|m| m.as_str())
        .map(|m| m == "initialize")
        .unwrap_or(false);
    if !is_initialize {
        return raw_line.to_string();
    }
    let Some(obj) = val.as_object_mut() else {
        return raw_line.to_string();
    };
    let params_val = obj.entry("params".to_string()).or_insert_with(|| json!({}));
    if !params_val.is_object() {
        *params_val = json!({});
    }
    if let Some(params_obj) = params_val.as_object_mut() {
        let missing_cid = params_obj
            .get("client_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing_cid {
            if let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) {
                params_obj.insert("client_id".to_string(), Value::String(cid.to_string()));
            }
        }
        let missing_tok = params_obj
            .get("handshake_token")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing_tok {
            if let Some(tok) = handshake_token.map(str::trim).filter(|s| !s.is_empty()) {
                params_obj.insert(
                    "handshake_token".to_string(),
                    Value::String(tok.to_string()),
                );
            }
        }
    }
    match serde_json::to_string(&val) {
        Ok(mut serialized) => {
            serialized.push('\n');
            serialized
        }
        Err(_) => raw_line.to_string(),
    }
}

fn execute_doctor_sequence<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &BridgeConfig,
) -> Result<DoctorReport, String> {
    let init_raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "anchor-mcp-bridge-doctor",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    })
    .to_string();
    let init_frame = inject_initialize_auth(
        &init_raw,
        config.client_id.as_deref(),
        config.handshake_token.as_deref(),
    );
    let init_resp = send_and_recv_jsonrpc(reader, writer, &init_frame, "initialize")?;
    if let Some(err) = init_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown initialize error");
        let code_hint = err
            .get("data")
            .and_then(|d| d.get("code").or_else(|| d.get("detail")))
            .and_then(|v| v.as_str())
            .unwrap_or("INIT_ERROR");
        return Err(format!(
            "initialize failed [{code_hint}]: {msg}. \
             Check that {ENV_CLIENT_ID} and {ENV_HANDSHAKE_TOKEN} match a whitelisted client in Anchor Vault."
        ));
    }
    let auth_client = init_resp
        .get("result")
        .and_then(|r| r.get("authenticatedClient"));
    let client_id = auth_client
        .and_then(|c| c.get("client_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let client_name = auth_client
        .and_then(|c| c.get("client_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let profile = auth_client
        .and_then(|c| c.get("profile"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let ping_frame = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n";
    let ping_resp = send_and_recv_jsonrpc(reader, writer, ping_frame, "ping")?;
    if let Some(err) = ping_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("ping failed");
        return Err(format!("ping failed: {msg}"));
    }

    let list_frame = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}\n";
    let list_resp = send_and_recv_jsonrpc(reader, writer, list_frame, "tools/list")?;
    if let Some(err) = list_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("tools/list failed");
        return Err(format!("tools/list failed: {msg}"));
    }
    let tools_count = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .map(|arr| arr.len())
        .unwrap_or(0);

    Ok(DoctorReport {
        endpoint: config.endpoint.clone(),
        client_id,
        client_name,
        profile,
        tools_count,
    })
}

fn send_and_recv_jsonrpc<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    frame: &str,
    step: &str,
) -> Result<Value, String> {
    writer
        .write_all(frame.as_bytes())
        .and_then(|_| writer.flush())
        .map_err(|e| format!("failed to send `{step}` frame: {e}"))?;
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("failed to read `{step}` response: {e}"))?;
    if n == 0 {
        return Err(format!(
            "pipe closed before `{step}` response was received (host may have stopped or locked)"
        ));
    }
    serde_json::from_str::<Value>(resp_line.trim())
        .map_err(|e| format!("invalid JSON-RPC response for `{step}`: {e}"))
}

#[cfg(windows)]
mod win_client {
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::Arc;

    type Handle = *mut std::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

    const ERROR_IO_PENDING: u32 = 997;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_OPERATION_ABORTED: u32 = 995;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn CreateEventW(
            lp_event_attributes: *mut std::ffi::c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            h_file: Handle,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut Overlapped) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    fn encode_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct EventHandle(Handle);

    impl EventHandle {
        fn new_manual() -> io::Result<Self> {
            let h = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct OverlappedPipe(Handle);

    // SAFETY: 管道使用 FILE_FLAG_OVERLAPPED 打开，读/写线程各自持有独立的 OVERLAPPED + Event，可安全并发。
    unsafe impl Send for OverlappedPipe {}
    unsafe impl Sync for OverlappedPipe {}

    impl OverlappedPipe {
        pub fn connect(pipe_name: &str) -> io::Result<Arc<Self>> {
            let wide = encode_wide(pipe_name);
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Arc::new(Self(h)))
        }

        pub fn cancel_io(&self) {
            unsafe {
                let _ = CancelIoEx(self.0, ptr::null_mut());
            }
        }

        pub fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let ev = EventHandle::new_manual()?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev.0,
            };
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut transferred,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let wait_ok = unsafe { GetOverlappedResult(self.0, &mut ov, &mut transferred, 1) };
                if wait_ok != 0 {
                    return Ok(transferred as usize);
                }
                let wait_err = unsafe { GetLastError() };
                if wait_err == ERROR_BROKEN_PIPE
                    || wait_err == ERROR_NO_DATA
                    || wait_err == ERROR_OPERATION_ABORTED
                {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(wait_err as i32));
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        pub fn write_all_overlapped(&self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let ev = EventHandle::new_manual()?;
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: ev.0,
                };
                let to_write = data.len().min(u32::MAX as usize) as u32;
                let mut transferred: u32 = 0;
                let ok = unsafe {
                    WriteFile(self.0, data.as_ptr(), to_write, &mut transferred, &mut ov)
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_IO_PENDING {
                        let wait_ok =
                            unsafe { GetOverlappedResult(self.0, &mut ov, &mut transferred, 1) };
                        if wait_ok == 0 {
                            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
                        }
                    } else {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                }
                if transferred == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
                }
                data = &data[transferred as usize..];
            }
            Ok(())
        }
    }

    impl Drop for OverlappedPipe {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct PipeReader(pub Arc<OverlappedPipe>);

    impl Read for PipeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_chunk(buf)
        }
    }

    pub struct PipeWriter(pub Arc<OverlappedPipe>);

    impl Write for PipeWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write_all_overlapped(buf)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn run_bridge(config: &BridgeConfig) -> Result<(), String> {
    let endpoint = &config.endpoint;
    let pipe = win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;

    let pipe_for_read = std::sync::Arc::clone(&pipe);
    let read_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(win_client::PipeReader(pipe_for_read));
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut writer = win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let outbound = inject_initialize_auth(
                    &line,
                    config.client_id.as_deref(),
                    config.handshake_token.as_deref(),
                );
                if writer.write_all(outbound.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    pipe.cancel_io();
    let _ = read_thread.join();
    Ok(())
}

#[cfg(windows)]
fn run_doctor(config: &BridgeConfig) -> Result<DoctorReport, String> {
    let endpoint = &config.endpoint;
    let pipe = win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut reader = BufReader::new(win_client::PipeReader(std::sync::Arc::clone(&pipe)));
    let mut writer = win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let res = execute_doctor_sequence(&mut reader, &mut writer, config);
    pipe.cancel_io();
    res
}

#[cfg(not(windows))]
fn run_bridge(config: &BridgeConfig) -> Result<(), String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone socket handle: {e}"))?;

    let read_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let outbound = inject_initialize_auth(
                    &line,
                    config.client_id.as_deref(),
                    config.handshake_token.as_deref(),
                );
                if writer.write_all(outbound.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let _ = writer.shutdown(Shutdown::Both);
    let _ = read_thread.join();
    Ok(())
}

#[cfg(not(windows))]
fn run_doctor(config: &BridgeConfig) -> Result<DoctorReport, String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone socket handle: {e}"))?;
    let mut reader = BufReader::new(stream);
    let res = execute_doctor_sequence(&mut reader, &mut writer, config);
    let _ = writer.shutdown(Shutdown::Both);
    res
}

fn main() -> ExitCode {
    let config = match parse_args() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("anchor-mcp-bridge: {msg}");
            return ExitCode::from(2);
        }
    };

    if config.doctor {
        match run_doctor(&config) {
            Ok(report) => {
                println!("Anchor Vault MCP Bridge Doctor: PASS");
                println!("  endpoint : {} (connected)", report.endpoint);
                println!(
                    "  client   : {} ({}) [profile={}]",
                    report.client_id, report.client_name, report.profile
                );
                println!("  ping     : OK");
                println!("  tools    : {} available", report.tools_count);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Anchor Vault MCP Bridge Doctor: FAIL");
                eprintln!("  endpoint : {}", config.endpoint);
                eprintln!("  reason   : {err}");
                eprintln!("  hints    :");
                eprintln!("    1. Ensure Anchor Vault desktop app is running and unlocked.");
                eprintln!("    2. Enable Outward MCP Host in Settings -> Local MCP Server.");
                eprintln!(
                    "    3. Set {ENV_CLIENT_ID} and {ENV_HANDSHAKE_TOKEN} (or pass --client-id / --token-env)."
                );
                return ExitCode::from(1);
            }
        }
    }

    if let Err(err) = run_bridge(&config) {
        eprintln!("anchor-mcp-bridge: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn inject_initialize_auth_adds_missing_credentials_and_preserves_params() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"claude-desktop","version":"1.0"}}}"#;
        let out = inject_initialize_auth(raw, Some("claude-1"), Some("avm_secret_tok"));
        assert!(out.ends_with('\n'));
        let parsed: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(parsed["params"]["protocolVersion"], "2024-11-05");
        assert_eq!(parsed["params"]["clientInfo"]["name"], "claude-desktop");
        assert_eq!(parsed["params"]["client_id"], "claude-1");
        assert_eq!(parsed["params"]["handshake_token"], "avm_secret_tok");
    }

    #[test]
    fn inject_initialize_auth_does_not_overwrite_existing_credentials() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"client_id":"explicit-id","handshake_token":"explicit-tok"}}"#;
        let out = inject_initialize_auth(raw, Some("env-id"), Some("env-tok"));
        let parsed: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(parsed["params"]["client_id"], "explicit-id");
        assert_eq!(parsed["params"]["handshake_token"], "explicit-tok");
    }

    #[test]
    fn inject_initialize_auth_passes_through_non_initialize_frames() {
        let raw = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        let out = inject_initialize_auth(raw, Some("c1"), Some("t1"));
        assert_eq!(out, raw);

        let tools = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n";
        let out2 = inject_initialize_auth(tools, Some("c1"), Some("t1"));
        assert_eq!(out2, tools);
    }

    #[test]
    fn parse_args_from_resolves_cli_and_custom_token_env() {
        let cfg = parse_args_from(
            vec![
                "--doctor".to_string(),
                "--endpoint".to_string(),
                r"\\.\pipe\custom-mcp".to_string(),
                "--client-id".to_string(),
                "cursor-ide".to_string(),
                "--token-env".to_string(),
                "MY_CUSTOM_TOKEN".to_string(),
            ],
            |k| match k {
                "MY_CUSTOM_TOKEN" => Some("avm_custom_999".to_string()),
                _ => None,
            },
        )
        .expect("parse ok")
        .expect("some config");
        assert!(cfg.doctor);
        assert_eq!(cfg.endpoint, r"\\.\pipe\custom-mcp");
        assert_eq!(cfg.client_id.as_deref(), Some("cursor-ide"));
        assert_eq!(cfg.handshake_token.as_deref(), Some("avm_custom_999"));
    }

    #[test]
    fn doctor_sequence_verifies_initialize_ping_and_tools_list() {
        let fake_responses = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"authenticatedClient\":{\"client_id\":\"cursor\",\"client_name\":\"Cursor IDE\",\"profile\":\"dev_blind_exec\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"vault.query\"},{\"name\":\"policy.query\"}]}}\n"
        );
        let mut reader = Cursor::new(fake_responses.as_bytes());
        let mut writer: Vec<u8> = Vec::new();
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: true,
        };
        let report = execute_doctor_sequence(&mut reader, &mut writer, &cfg).expect("doctor ok");
        assert_eq!(report.client_id, "cursor");
        assert_eq!(report.profile, "dev_blind_exec");
        assert_eq!(report.tools_count, 2);

        let sent = String::from_utf8(writer).expect("utf8");
        let sent_lines: Vec<&str> = sent.lines().collect();
        assert_eq!(sent_lines.len(), 3);
        let first: Value = serde_json::from_str(sent_lines[0]).unwrap();
        assert_eq!(first["method"], "initialize");
        assert_eq!(first["params"]["client_id"], "cursor");
        assert_eq!(first["params"]["handshake_token"], "avm_tok");
    }
}
