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

#[cfg(windows)]
const DEFAULT_ENDPOINT: &str = r"\\.\pipe\anchor-vault-mcp";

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
         Usage:\n  anchor-mcp-bridge [--stdio] [--endpoint <pipe-or-socket-path>]\n\
         Default endpoint: {}",
        default_endpoint()
    );
}

fn parse_args() -> Result<Option<String>, String> {
    let mut args = std::env::args().skip(1);
    let mut endpoint: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => {}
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
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    Ok(Some(endpoint.unwrap_or_else(default_endpoint)))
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
fn run_bridge(endpoint: &str) -> Result<(), String> {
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
                if writer.write_all(line.as_bytes()).is_err() || writer.flush().is_err() {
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

#[cfg(not(windows))]
fn run_bridge(endpoint: &str) -> Result<(), String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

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
                if writer.write_all(line.as_bytes()).is_err() || writer.flush().is_err() {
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

fn main() -> ExitCode {
    let endpoint = match parse_args() {
        Ok(Some(ep)) => ep,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("anchor-mcp-bridge: {msg}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = run_bridge(&endpoint) {
        eprintln!("anchor-mcp-bridge: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
