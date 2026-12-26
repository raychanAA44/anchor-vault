//! Windows 隐私剪贴板护栏（P1B）。
//!
//! 设计要点：
//! * 只写 `CF_UNICODETEXT`，同时注册并写入三个 Windows 隐私格式：
//!   `ExcludeClipboardContentFromMonitorProcessing`（DWORD 1）、
//!   `CanIncludeInClipboardHistory`（DWORD 0）、
//!   `CanUploadContentToCloudClipboard`（DWORD 0）；
//! * 内存中只保留明文 SHA-256 与 Win32 序列号，不保留明文引用；
//! * 每次复制生成单调递增 `copy_gen`，旧 TTL 定时器发现代次不匹配立即退出；
//! * TTL 清理与锁定清理都走单次 `OpenClipboard` 内的原子校验与清空，
//!   先比对 `GetClipboardSequenceNumber()`，再比对 SHA-256，绝不误删用户新内容；
//! * 剪贴板被其他进程占用时保留所有权并做有限短退避重试；
//! * 所有 UTF-16 缓冲与本地明文临时缓冲统一 `Zeroizing`。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::core::crypto;

#[cfg(test)]
use std::sync::atomic::AtomicU32;

#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    #[error("剪贴板当前不可用: {0}")]
    Unavailable(String),
    #[error("剪贴板操作失败: {0}")]
    Io(String),
}

/// 可替换后端：生产走 Win32，单元测试走内存 Mock。
pub trait ClipboardBackend: Send + Sync {
    fn write_private_text(&self, text: &str) -> Result<(), ClipboardError>;
    fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError>;
    fn clear(&self) -> Result<(), ClipboardError>;

    /// Win32 `GetClipboardSequenceNumber`；Mock 可模拟递增/跳变。
    fn sequence_number(&self) -> Option<u32> {
        None
    }

    /// 默认实现用于 Mock 与跨平台；Win32 覆盖为单次 `OpenClipboard` 原子操作。
    fn clear_if_matching(
        &self,
        expected_sha256: &str,
        expected_seq: Option<u32>,
    ) -> Result<bool, ClipboardError> {
        if let Some(expected) = expected_seq {
            if self.sequence_number() != Some(expected) {
                return Ok(false);
            }
        }
        match self.read_text()? {
            Some(current) if crypto::sha256_hex(current.as_bytes()) == expected_sha256 => {
                self.clear()?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// 写入私有剪贴板并返回明文 SHA-256（十六进制）。
///
/// 明文只在调用栈短暂存在，返回值仅为不可逆摘要。
pub fn write_private(
    backend: &dyn ClipboardBackend,
    text: &str,
) -> Result<String, ClipboardError> {
    backend.write_private_text(text)?;
    Ok(crypto::sha256_hex(text.as_bytes()))
}

/// 仅当当前剪贴板文本的 SHA-256 与期望值一致时才清空。
///
/// 返回 `true` 表示确实执行了清空；`false` 表示用户已经复制了新内容，
/// 必须保持原样。
#[allow(dead_code)] // 保留为公开测试接缝；生产统一走代次 + 序列号原子清理。
pub fn clear_if_unchanged(
    backend: &dyn ClipboardBackend,
    expected_sha256: &str,
) -> Result<bool, ClipboardError> {
    backend.clear_if_matching(expected_sha256, None)
}

#[derive(Clone)]
struct OwnedClipboardState {
    copy_gen: u64,
    sha256: String,
    seq_num: Option<u32>,
}

/// 当前仍由本应用持有的剪贴板内容摘要与代次。
static OWNED_STATE: Mutex<Option<OwnedClipboardState>> = Mutex::new(None);
static COPY_GEN: AtomicU64 = AtomicU64::new(0);
static COPY_LOCK: Mutex<()> = Mutex::new(());
static NATIVE: NativeClipboard = NativeClipboard;

const CLEAR_RETRY_DELAYS: [Duration; 6] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
    Duration::from_millis(1000),
];

/// 生产入口：写入隐私剪贴板、登记所有权并按 TTL 调度后台清理。
pub fn copy_private(text: &str, ttl_secs: u64) -> Result<String, ClipboardError> {
    let (copy_gen, sha256, seq_num) = register_owned(&NATIVE, text)?;
    schedule_clear(copy_gen, sha256.clone(), seq_num, ttl_secs);
    Ok(sha256)
}

/// 锁定金库时同步清理；首次打开失败时保留所有权并异步有限重试。
///
/// 返回 `true` 表示本次调用已确认清空或已确认不再拥有（用户已复制新内容）。
pub fn clear_if_owned() -> bool {
    let Some(state) = owned_snapshot() else {
        return false;
    };
    match NATIVE.clear_if_matching(&state.sha256, state.seq_num) {
        Ok(cleared) => {
            finish_owned_if_current(state.copy_gen);
            cleared
        }
        Err(_) => {
            std::thread::spawn(move || {
                retry_native_clear(state);
            });
            false
        }
    }
}

fn retry_native_clear(state: OwnedClipboardState) {
    for delay in CLEAR_RETRY_DELAYS {
        std::thread::sleep(delay);
        if !is_current(&state.copy_gen, &state.sha256) {
            return;
        }
        match NATIVE.clear_if_matching(&state.sha256, state.seq_num) {
            Ok(_) => {
                finish_owned_if_current(state.copy_gen);
                return;
            }
            Err(_) => {}
        }
    }
    finish_owned_if_current(state.copy_gen);
}

fn register_owned(
    backend: &dyn ClipboardBackend,
    text: &str,
) -> Result<(u64, String, Option<u32>), ClipboardError> {
    // 串行化“写系统剪贴板 + 登记代次”，避免两次并发复制交错导致代次与
    // 实际剪贴板内容错配。
    let _copy_guard = COPY_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let copy_gen = COPY_GEN.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    // 先登记新代次，确保旧 TTL 定时器醒来时立即发现代次不匹配。
    if let Ok(mut guard) = OWNED_STATE.lock() {
        *guard = Some(OwnedClipboardState {
            copy_gen,
            sha256: String::new(),
            seq_num: None,
        });
    }
    if let Err(err) = write_private(backend, text) {
        if let Ok(mut guard) = OWNED_STATE.lock() {
            if guard.as_ref().map(|state| state.copy_gen) == Some(copy_gen) {
                *guard = None;
            }
        }
        return Err(err);
    }
    let seq_num = backend.sequence_number();
    let sha256 = crypto::sha256_hex(text.as_bytes());
    if let Ok(mut guard) = OWNED_STATE.lock() {
        if guard.as_ref().map(|state| state.copy_gen) == Some(copy_gen) {
            *guard = Some(OwnedClipboardState {
                copy_gen,
                sha256: sha256.clone(),
                seq_num,
            });
        }
    }
    Ok((copy_gen, sha256, seq_num))
}

fn owned_snapshot() -> Option<OwnedClipboardState> {
    OWNED_STATE
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        // 空摘要代表“复制进行中”的占位代次，此时不得触发清理或认领。
        .filter(|state| !state.sha256.is_empty())
}

fn is_current(copy_gen: &u64, sha256: &str) -> bool {
    OWNED_STATE
        .lock()
        .map(|guard| {
            guard
                .as_ref()
                .map(|state| state.copy_gen == *copy_gen && state.sha256 == sha256)
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn finish_owned_if_current(copy_gen: u64) {
    if let Ok(mut guard) = OWNED_STATE.lock() {
        if guard.as_ref().map(|state| state.copy_gen) == Some(copy_gen) {
            *guard = None;
        }
    }
}

fn expire_owned(
    backend: &dyn ClipboardBackend,
    copy_gen: u64,
    sha256: &str,
    seq_num: Option<u32>,
) -> Result<bool, ClipboardError> {
    if !is_current(&copy_gen, sha256) {
        return Ok(false);
    }
    match backend.clear_if_matching(sha256, seq_num) {
        Ok(cleared) => {
            finish_owned_if_current(copy_gen);
            Ok(cleared)
        }
        Err(err) => Err(err),
    }
}

fn schedule_clear(copy_gen: u64, sha256: String, seq_num: Option<u32>, ttl_secs: u64) {
    let ttl_secs = ttl_secs.max(1);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(ttl_secs));
        if !is_current(&copy_gen, &sha256) {
            return;
        }
        match expire_owned(&NATIVE, copy_gen, &sha256, seq_num) {
            Ok(_) => return,
            Err(_) => {}
        }
        for delay in CLEAR_RETRY_DELAYS {
            std::thread::sleep(delay);
            if !is_current(&copy_gen, &sha256) {
                return;
            }
            match expire_owned(&NATIVE, copy_gen, &sha256, seq_num) {
                Ok(_) => return,
                Err(_) => {}
            }
        }
        finish_owned_if_current(copy_gen);
    });
}

// ---------------------------------------------------------------------------
// Windows 原生实现
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub struct NativeClipboard;

#[cfg(windows)]
impl ClipboardBackend for NativeClipboard {
    fn write_private_text(&self, text: &str) -> Result<(), ClipboardError> {
        win32::write_private_text(text)
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError> {
        win32::read_unicode_text()
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        win32::empty_clipboard()
    }

    fn sequence_number(&self) -> Option<u32> {
        Some(win32::sequence_number())
    }

    fn clear_if_matching(
        &self,
        expected_sha256: &str,
        expected_seq: Option<u32>,
    ) -> Result<bool, ClipboardError> {
        win32::clear_if_matching(expected_sha256, expected_seq)
    }
}

#[cfg(not(windows))]
pub struct NativeClipboard;

#[cfg(not(windows))]
impl ClipboardBackend for NativeClipboard {
    fn write_private_text(&self, _text: &str) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unavailable(
            "当前平台未实现原生隐私剪贴板".to_string(),
        ))
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError> {
        Err(ClipboardError::Unavailable(
            "当前平台未实现原生隐私剪贴板".to_string(),
        ))
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unavailable(
            "当前平台未实现原生隐私剪贴板".to_string(),
        ))
    }
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::sync::mpsc;
    use std::sync::OnceLock;
    use std::time::Duration;

    use zeroize::Zeroizing;

    use super::ClipboardError;
    use crate::core::crypto;

    type Bool = i32;
    type Uint = u32;
    type Wparam = usize;
    type Lparam = isize;
    type Lresult = isize;
    type Handle = *mut c_void;
    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;

    const CF_UNICODETEXT: Uint = 13;
    const GMEM_MOVEABLE: Uint = 0x0002;
    const HWND_MESSAGE: Hwnd = -3isize as Hwnd;

    const PRIVACY_FORMATS: [(&str, u32); 3] = [
        ("ExcludeClipboardContentFromMonitorProcessing", 1),
        ("CanIncludeInClipboardHistory", 0),
        ("CanUploadContentToCloudClipboard", 0),
    ];

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: Uint,
        w_param: Wparam,
        l_param: Lparam,
        time: u32,
        pt: Point,
        private: u32,
    }

    #[repr(C)]
    struct WndClassW {
        style: Uint,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> Lresult>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Handle,
        h_cursor: Handle,
        hbr_background: Handle,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(owner: Hwnd) -> Bool;
        fn CloseClipboard() -> Bool;
        fn EmptyClipboard() -> Bool;
        fn IsClipboardFormatAvailable(format: Uint) -> Bool;
        fn GetClipboardData(format: Uint) -> Handle;
        fn SetClipboardData(format: Uint, data: Handle) -> Handle;
        fn RegisterClipboardFormatW(name: *const u16) -> Uint;
        fn GetClipboardSequenceNumber() -> Uint;
        fn RegisterClassW(class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Hwnd,
            menu: Handle,
            instance: Hinstance,
            param: *mut c_void,
        ) -> Hwnd;
        fn PostMessageW(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> Bool;
        fn DefWindowProcW(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> Lresult;
        fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: Uint, max: Uint) -> Bool;
        fn TranslateMessage(msg: *const Msg) -> Bool;
        fn DispatchMessageW(msg: *const Msg) -> Lresult;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: Uint, bytes: usize) -> Handle;
        fn GlobalLock(handle: Handle) -> *mut c_void;
        fn GlobalUnlock(handle: Handle) -> Bool;
        fn GlobalSize(handle: Handle) -> usize;
        fn GlobalFree(handle: Handle) -> Handle;
        fn GetModuleHandleW(name: *const u16) -> Hinstance;
    }

    const WM_APP_WAKE: Uint = 0x8000 + 1;
    const OWNER_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// 统一路由至 owner_window 所属 STA 线程的剪贴板请求。
    ///
    /// Win32 剪贴板 API（`OpenClipboard(hwnd)` / `EmptyClipboard` / `SetClipboardData`）
    /// 必须在创建该 `HWND` 的同一线程内执行；跨线程调用会导致剪贴板归属/线程队列
    /// 异常（表现为 SetClipboardData 返回非空但 CF_UNICODETEXT 不可读）。因此全部读写清
    /// 操作通过本通道串行投递并在所有者线程内原子完成。
    enum ClipboardRequest {
        Write {
            text: Zeroizing<String>,
            reply: mpsc::Sender<Result<(), ClipboardError>>,
        },
        Read {
            reply: mpsc::Sender<Result<Option<Zeroizing<String>>, ClipboardError>>,
        },
        Clear {
            reply: mpsc::Sender<Result<(), ClipboardError>>,
        },
        ClearIfMatching {
            expected_sha256: String,
            expected_seq: Option<u32>,
            reply: mpsc::Sender<Result<bool, ClipboardError>>,
        },
    }

    struct ClipboardOwnerHandle {
        hwnd: usize,
        sender: mpsc::Sender<ClipboardRequest>,
    }

    static CLIPBOARD_OWNER: OnceLock<Option<ClipboardOwnerHandle>> = OnceLock::new();

    fn owner_handle() -> Option<&'static ClipboardOwnerHandle> {
        CLIPBOARD_OWNER.get_or_init(spawn_owner_thread).as_ref()
    }

    /// 持久化 message-only 隐藏窗口 STA 线程：独占 HWND 并串行执行全部剪贴板操作。
    fn spawn_owner_thread() -> Option<ClipboardOwnerHandle> {
        let (request_tx, request_rx) = mpsc::channel::<ClipboardRequest>();
        let (hwnd_tx, hwnd_rx) = mpsc::channel::<usize>();
        let spawned = std::thread::Builder::new()
            .name("anchor-vault-clipboard-sta".to_string())
            .spawn(move || unsafe {
                let instance = GetModuleHandleW(std::ptr::null());
                let class_name = wide(&format!(
                    "AnchorVaultClipboardWindow-{}",
                    std::process::id()
                ));
                let class = WndClassW {
                    style: 0,
                    lpfn_wnd_proc: Some(window_proc),
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: instance,
                    h_icon: std::ptr::null_mut(),
                    h_cursor: std::ptr::null_mut(),
                    hbr_background: std::ptr::null_mut(),
                    lpsz_menu_name: std::ptr::null(),
                    lpsz_class_name: class_name.as_ptr(),
                };
                if RegisterClassW(&class) == 0 {
                    let _ = hwnd_tx.send(0);
                    return;
                }
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null_mut(),
                );
                if hwnd.is_null() {
                    let _ = hwnd_tx.send(0);
                    return;
                }
                if hwnd_tx.send(hwnd as usize).is_err() {
                    return;
                }
                loop {
                    loop {
                        match request_rx.try_recv() {
                            Ok(request) => handle_owner_request(hwnd, request),
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => return,
                        }
                    }
                    let mut message: Msg = std::mem::zeroed();
                    let ret = GetMessageW(&mut message, std::ptr::null_mut(), 0, 0);
                    if ret <= 0 {
                        return;
                    }
                    let _ = TranslateMessage(&message);
                    let _ = DispatchMessageW(&message);
                }
            });
        if spawned.is_err() {
            return None;
        }
        let hwnd_raw = hwnd_rx.recv_timeout(OWNER_REQUEST_TIMEOUT).ok()?;
        if hwnd_raw == 0 {
            return None;
        }
        Some(ClipboardOwnerHandle {
            hwnd: hwnd_raw,
            sender: request_tx,
        })
    }

    fn handle_owner_request(hwnd: Hwnd, request: ClipboardRequest) {
        match request {
            ClipboardRequest::Write { text, reply } => {
                let result = write_private_text_locked(hwnd, &text);
                let _ = reply.send(result);
            }
            ClipboardRequest::Read { reply } => {
                let result = with_clipboard(hwnd, read_unicode_text_raw);
                let _ = reply.send(result);
            }
            ClipboardRequest::Clear { reply } => {
                let result = with_clipboard(hwnd, empty_clipboard_raw);
                let _ = reply.send(result);
            }
            ClipboardRequest::ClearIfMatching {
                expected_sha256,
                expected_seq,
                reply,
            } => {
                let result = clear_if_matching_locked(hwnd, &expected_sha256, expected_seq);
                let _ = reply.send(result);
            }
        }
    }

    fn post_owner_request<T>(
        build: impl FnOnce(mpsc::Sender<Result<T, ClipboardError>>) -> ClipboardRequest,
    ) -> Result<T, ClipboardError> {
        let Some(owner) = owner_handle() else {
            return Err(ClipboardError::Unavailable(
                "无法创建剪贴板所有者窗口".to_string(),
            ));
        };
        let (reply_tx, reply_rx) = mpsc::channel::<Result<T, ClipboardError>>();
        owner
            .sender
            .send(build(reply_tx))
            .map_err(|_| ClipboardError::Unavailable("剪贴板所有者线程不可用".to_string()))?;
        // SAFETY: 唤醒所有者线程消息泵处理请求队列；失败仅意味着线程即将退出。
        unsafe {
            let _ = PostMessageW(owner.hwnd as Hwnd, WM_APP_WAKE, 0, 0);
        }
        reply_rx
            .recv_timeout(OWNER_REQUEST_TIMEOUT)
            .map_err(|_| ClipboardError::Unavailable("剪贴板操作超时".to_string()))?
    }

    unsafe extern "system" fn window_proc(
        hwnd: Hwnd,
        msg: Uint,
        wparam: Wparam,
        lparam: Lparam,
    ) -> Lresult {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    /// 仅允许在持有 owner_window 的 STA 线程内调用。
    fn with_clipboard<T>(
        owner: Hwnd,
        operation: impl FnOnce() -> Result<T, ClipboardError>,
    ) -> Result<T, ClipboardError> {
        if owner.is_null() {
            return Err(ClipboardError::Unavailable(
                "无法创建剪贴板所有者窗口".to_string(),
            ));
        }
        let mut last_error =
            ClipboardError::Unavailable("剪贴板被其他进程占用".to_string());
        for _ in 0..10 {
            // SAFETY: owner 是同一线程创建的持久化 message-only 窗口，不是 NULL。
            if unsafe { OpenClipboard(owner) } != 0 {
                let result = operation();
                // SAFETY: 与成功的 `OpenClipboard` 成对调用。
                unsafe {
                    let _ = CloseClipboard();
                }
                return result;
            }
            last_error = ClipboardError::Unavailable(
                "剪贴板被其他进程占用或当前不可打开".to_string(),
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(last_error)
    }

    /// 在持有剪贴板锁的前提下原子清空（仅限 owner_window 线程）。
    fn empty_clipboard_raw() -> Result<(), ClipboardError> {
        // SAFETY: 调用方已通过 `with_clipboard` 持有剪贴板锁。
        if unsafe { EmptyClipboard() } == 0 {
            return Err(ClipboardError::Io("EmptyClipboard 失败".to_string()));
        }
        Ok(())
    }

    pub(super) fn empty_clipboard() -> Result<(), ClipboardError> {
        post_owner_request(|reply| ClipboardRequest::Clear { reply })
    }

    pub(super) fn sequence_number() -> u32 {
        // SAFETY: `GetClipboardSequenceNumber` 无前置条件。
        unsafe { GetClipboardSequenceNumber() }
    }

    pub(super) fn unicode_text_available() -> bool {
        // SAFETY: 无前置条件。
        unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) != 0 }
    }

    pub(super) fn write_private_text(text: &str) -> Result<(), ClipboardError> {
        let owned: Zeroizing<String> = Zeroizing::new(text.to_string());
        post_owner_request(|reply| ClipboardRequest::Write { text: owned, reply })
    }

    /// 全部准备工作与写入 / EmptyClipboard / CloseClipboard 均在 owner_window 线程原子完成。
    fn write_private_text_locked(owner: Hwnd, text: &str) -> Result<(), ClipboardError> {
        // 先完成注册、UTF-16 缓冲与全部 HGLOBAL 预分配，确认全部就绪后才
        // 打开剪贴板并 EmptyClipboard，绝不在分配失败时先毁掉原剪贴板。
        let prepared = PreparedClipboard::new(text)?;
        let expected_sha256 = crypto::sha256_hex(text.as_bytes());
        with_clipboard(owner, move || prepared.commit())?;
        // CloseClipboard 后确定性自检：格式必须可读且回读摘要与明文一致。
        if !unicode_text_available() {
            return Err(ClipboardError::Io(
                "剪贴板写入自检失败：CF_UNICODETEXT 不可用".to_string(),
            ));
        }
        let readback = with_clipboard(owner, read_unicode_text_raw)?;
        match readback {
            Some(current) if crypto::sha256_hex(current.as_bytes()) == expected_sha256 => Ok(()),
            _ => Err(ClipboardError::Io(
                "剪贴板写入自检失败：回读明文摘要不一致".to_string(),
            )),
        }
    }

    pub(super) fn read_unicode_text() -> Result<Option<Zeroizing<String>>, ClipboardError> {
        post_owner_request(|reply| ClipboardRequest::Read { reply })
    }

    /// 在持有剪贴板锁的前提下读取文本（仅限 owner_window 线程）。
    fn read_unicode_text_raw() -> Result<Option<Zeroizing<String>>, ClipboardError> {
        // SAFETY: 调用方已持有剪贴板锁。
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
            return Ok(None);
        }
        // SAFETY: 同上；返回句柄由剪贴板系统拥有，不得释放。
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return Ok(None);
        }
        // SAFETY: 句柄有效且已锁定。
        let locked = unsafe { GlobalLock(handle) };
        if locked.is_null() {
            return Err(ClipboardError::Io(
                "GlobalLock(CF_UNICODETEXT) 失败".to_string(),
            ));
        }
        // SAFETY: `GlobalSize` 给出系统分配字节数。
        let bytes = unsafe { GlobalSize(handle) };
        let unit_len = bytes / std::mem::size_of::<u16>();
        let mut units: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(unit_len));
        // SAFETY: `locked` 指向 `unit_len` 个 u16。
        unsafe {
            let ptr = locked as *const u16;
            for index in 0..unit_len {
                let unit = *ptr.add(index);
                if unit == 0 {
                    break;
                }
                units.push(unit);
            }
            let _ = GlobalUnlock(handle);
        }
        Ok(Some(Zeroizing::new(String::from_utf16_lossy(&units))))
    }

    pub(super) fn clear_if_matching(
        expected_sha256: &str,
        expected_seq: Option<u32>,
    ) -> Result<bool, ClipboardError> {
        let expected_sha256 = expected_sha256.to_string();
        post_owner_request(|reply| ClipboardRequest::ClearIfMatching {
            expected_sha256,
            expected_seq,
            reply,
        })
    }

    /// 单次 OpenClipboard 内完成序列号比对、文本 SHA-256 校验与清空（owner_window 线程）。
    fn clear_if_matching_locked(
        owner: Hwnd,
        expected_sha256: &str,
        expected_seq: Option<u32>,
    ) -> Result<bool, ClipboardError> {
        with_clipboard(owner, || {
            if let Some(expected) = expected_seq {
                // SAFETY: 无前置条件。
                if unsafe { GetClipboardSequenceNumber() } != expected {
                    return Ok(false);
                }
            }
            let Some(current) = read_unicode_text_raw()? else {
                return Ok(false);
            };
            if crypto::sha256_hex(current.as_bytes()) != expected_sha256 {
                return Ok(false);
            }
            empty_clipboard_raw()?;
            Ok(true)
        })
    }

    struct PreparedClipboard {
        dwords: [(Uint, Handle); 3],
        text: Handle,
        _text_units: Zeroizing<Vec<u16>>,
    }

    impl PreparedClipboard {
        fn new(text: &str) -> Result<Self, ClipboardError> {
            let mut prepared = Self {
                dwords: [(0, std::ptr::null_mut()); 3],
                text: std::ptr::null_mut(),
                _text_units: Zeroizing::new(Vec::new()),
            };
            for (index, (name, value)) in PRIVACY_FORMATS.iter().enumerate() {
                let format = register_format(name)?;
                let handle = alloc_hglobal(&value.to_le_bytes())?;
                prepared.dwords[index] = (format, handle);
            }
            let mut units: Zeroizing<Vec<u16>> =
                Zeroizing::new(text.encode_utf16().collect());
            units.push(0);
            // SAFETY: `units` 以 u16 连续存储且长度匹配。
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    units.as_ptr() as *const u8,
                    units.len() * std::mem::size_of::<u16>(),
                )
            };
            prepared.text = alloc_hglobal(bytes)?;
            prepared._text_units = units;
            Ok(prepared)
        }

        fn commit(mut self) -> Result<(), ClipboardError> {
            empty_clipboard_raw()?;
            // 规范顺序：先写入主载荷 CF_UNICODETEXT，再附加三项隐私排除格式。
            if !self.text.is_null() {
                let current = self.text;
                // SAFETY: 调用方持有剪贴板锁；成功后所有权移交系统。
                let stored = unsafe { SetClipboardData(CF_UNICODETEXT, current) };
                if stored.is_null() {
                    // SAFETY: 移交失败，句柄仍归本函数所有。
                    unsafe {
                        let _ = GlobalFree(current);
                    }
                    self.text = std::ptr::null_mut();
                    return Err(ClipboardError::Io(
                        "SetClipboardData(CF_UNICODETEXT) 失败".to_string(),
                    ));
                }
                self.text = std::ptr::null_mut();
            }
            for (format, handle) in self.dwords.iter_mut() {
                if handle.is_null() {
                    continue;
                }
                let current = *handle;
                // SAFETY: 调用方持有剪贴板锁；成功后所有权移交系统。
                let stored = unsafe { SetClipboardData(*format, current) };
                if stored.is_null() {
                    // SAFETY: 移交失败，句柄仍归本函数所有。
                    unsafe {
                        let _ = GlobalFree(current);
                    }
                    *handle = std::ptr::null_mut();
                    return Err(ClipboardError::Io(format!(
                        "SetClipboardData({format}) 失败"
                    )));
                }
                *handle = std::ptr::null_mut();
            }
            Ok(())
        }
    }

    impl Drop for PreparedClipboard {
        fn drop(&mut self) {
            for (_, handle) in self.dwords.iter_mut() {
                if !handle.is_null() {
                    // SAFETY: 未移交的句柄仍归本结构所有。
                    unsafe {
                        let _ = GlobalFree(*handle);
                    }
                    *handle = std::ptr::null_mut();
                }
            }
            if !self.text.is_null() {
                unsafe {
                    let _ = GlobalFree(self.text);
                }
                self.text = std::ptr::null_mut();
            }
        }
    }

    fn register_format(name: &str) -> Result<Uint, ClipboardError> {
        let wide = wide(name);
        // SAFETY: 名称以 NUL 结尾且在调用期间保持有效。
        let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if format == 0 {
            return Err(ClipboardError::Io(format!(
                "RegisterClipboardFormatW({name}) 失败"
            )));
        }
        Ok(format)
    }

    fn alloc_hglobal(bytes: &[u8]) -> Result<Handle, ClipboardError> {
        if bytes.is_empty() {
            return Err(ClipboardError::Io(
                "拒绝写入空剪贴板载荷".to_string(),
            ));
        }
        // SAFETY: `GlobalAlloc` 返回可移动全局内存；失败返回空指针。
        let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if handle.is_null() {
            return Err(ClipboardError::Io("GlobalAlloc 失败".to_string()));
        }
        // SAFETY: 句柄由本函数持有且长度匹配。
        let locked = unsafe { GlobalLock(handle) };
        if locked.is_null() {
            // SAFETY: 未移交，句柄仍归本函数所有。
            unsafe {
                let _ = GlobalFree(handle);
            }
            return Err(ClipboardError::Io("GlobalLock 失败".to_string()));
        }
        // SAFETY: `locked` 至少可写 `bytes.len()` 字节。
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), locked as *mut u8, bytes.len());
            let _ = GlobalUnlock(handle);
        }
        Ok(handle)
    }

    fn wide(value: &str) -> Zeroizing<Vec<u16>> {
        let mut out: Vec<u16> = value.encode_utf16().collect();
        out.push(0);
        Zeroizing::new(out)
    }
}

// ---------------------------------------------------------------------------
// 单元测试：可注入 Mock，绝不触碰真实系统剪贴板
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) struct MockClipboard {
    text: Mutex<Option<String>>,
    formats: Mutex<Vec<(String, u32)>>,
    clear_count: Mutex<u32>,
    seq: AtomicU32,
    clear_failures: AtomicU32,
}

#[cfg(test)]
impl MockClipboard {
    pub(crate) fn new() -> Self {
        Self {
            text: Mutex::new(None),
            formats: Mutex::new(Vec::new()),
            clear_count: Mutex::new(0),
            seq: AtomicU32::new(0),
            clear_failures: AtomicU32::new(0),
        }
    }

    pub(crate) fn set_user_text(&self, text: &str) {
        *self.text.lock().unwrap() = Some(text.to_string());
        self.seq.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn set_sequence_number(&self, value: u32) {
        self.seq.store(value, Ordering::SeqCst);
    }

    pub(crate) fn fail_clear_times(&self, times: u32) {
        self.clear_failures.store(times, Ordering::SeqCst);
    }

    pub(crate) fn text(&self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }

    pub(crate) fn format(&self, name: &str) -> Option<u32> {
        self.formats
            .lock()
            .unwrap()
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| *value)
    }

    pub(crate) fn clear_count(&self) -> u32 {
        *self.clear_count.lock().unwrap()
    }
}

#[cfg(test)]
impl ClipboardBackend for MockClipboard {
    fn write_private_text(&self, text: &str) -> Result<(), ClipboardError> {
        *self.text.lock().unwrap() = Some(text.to_string());
        let mut formats = self.formats.lock().unwrap();
        formats.clear();
        formats.push((
            "ExcludeClipboardContentFromMonitorProcessing".to_string(),
            1,
        ));
        formats.push(("CanIncludeInClipboardHistory".to_string(), 0));
        formats.push(("CanUploadContentToCloudClipboard".to_string(), 0));
        self.seq.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError> {
        Ok(self
            .text
            .lock()
            .unwrap()
            .clone()
            .map(Zeroizing::new))
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        let remaining = self.clear_failures.load(Ordering::SeqCst);
        if remaining > 0 {
            self.clear_failures.store(remaining - 1, Ordering::SeqCst);
            return Err(ClipboardError::Unavailable(
                "mock clipboard busy".to_string(),
            ));
        }
        *self.text.lock().unwrap() = None;
        *self.clear_count.lock().unwrap() += 1;
        self.seq.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn sequence_number(&self) -> Option<u32> {
        Some(self.seq.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
pub(crate) fn copy_private_with_backend(
    backend: &dyn ClipboardBackend,
    text: &str,
) -> Result<(u64, String, Option<u32>), ClipboardError> {
    register_owned(backend, text)
}

#[cfg(test)]
pub(crate) fn expire_owned_generation(
    backend: &dyn ClipboardBackend,
    copy_gen: u64,
    sha256: &str,
    seq_num: Option<u32>,
) -> Result<bool, ClipboardError> {
    expire_owned(backend, copy_gen, sha256, seq_num)
}

#[cfg(test)]
pub(crate) fn clear_if_owned_with_backend(
    backend: &dyn ClipboardBackend,
    retry_delays: &[Duration],
) -> bool {
    let Some(state) = owned_snapshot() else {
        return false;
    };
    match backend.clear_if_matching(&state.sha256, state.seq_num) {
        Ok(cleared) => {
            finish_owned_if_current(state.copy_gen);
            return cleared;
        }
        Err(_) => {}
    }
    for delay in retry_delays {
        std::thread::sleep(*delay);
        if !is_current(&state.copy_gen, &state.sha256) {
            return false;
        }
        match backend.clear_if_matching(&state.sha256, state.seq_num) {
            Ok(cleared) => {
                finish_owned_if_current(state.copy_gen);
                return cleared;
            }
            Err(_) => {}
        }
    }
    finish_owned_if_current(state.copy_gen);
    false
}

#[cfg(test)]
pub(crate) fn current_owned_generation() -> Option<u64> {
    owned_snapshot().map(|state| state.copy_gen)
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn private_copy_sets_all_history_exclusion_formats() {
        let clipboard = MockClipboard::new();
        write_private(&clipboard, "sensitive-token-42").unwrap();

        assert_eq!(
            clipboard.format("ExcludeClipboardContentFromMonitorProcessing"),
            Some(1)
        );
        assert_eq!(clipboard.format("CanIncludeInClipboardHistory"), Some(0));
        assert_eq!(
            clipboard.format("CanUploadContentToCloudClipboard"),
            Some(0)
        );
    }

    #[test]
    fn sha256_match_clears_clipboard() {
        let clipboard = MockClipboard::new();
        let sha256 = write_private(&clipboard, "copy-me-once").unwrap();

        assert!(clear_if_unchanged(&clipboard, &sha256).unwrap());
        assert_eq!(clipboard.text(), None);
        assert_eq!(clipboard.clear_count(), 1);
    }

    #[test]
    fn sha256_mismatch_preserves_user_new_clipboard() {
        let clipboard = MockClipboard::new();
        let sha256 = write_private(&clipboard, "vault-owned-value").unwrap();
        clipboard.set_user_text("user copied something else");

        assert!(!clear_if_unchanged(&clipboard, &sha256).unwrap());
        assert_eq!(
            clipboard.text().as_deref(),
            Some("user copied something else")
        );
        assert_eq!(clipboard.clear_count(), 0);
    }

    #[test]
    fn empty_clipboard_is_not_cleared() {
        let clipboard = MockClipboard::new();
        assert!(!clear_if_unchanged(&clipboard, "deadbeef").unwrap());
        assert_eq!(clipboard.clear_count(), 0);
    }

    #[test]
    fn sha256_is_hex_of_plaintext_only() {
        let clipboard = MockClipboard::new();
        let sha256 = write_private(&clipboard, "abc").unwrap();
        assert_eq!(
            sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(!sha256.contains("abc"));
    }

    #[test]
    fn same_value_recopy_gets_new_generation_and_stale_timer_is_harmless() {
        let _guard = TEST_STATE_LOCK.lock().unwrap();
        let clipboard = MockClipboard::new();
        let (gen1, sha1, seq1) = copy_private_with_backend(&clipboard, "same-value").unwrap();
        let (gen2, sha2, seq2) = copy_private_with_backend(&clipboard, "same-value").unwrap();

        assert_eq!(sha1, sha2);
        assert_ne!(gen1, gen2, "同值重拷必须生成新的 copy_gen");
        assert_ne!(seq1, seq2, "同值重拷必须记录新的 Win32 序列号");
        assert_eq!(current_owned_generation(), Some(gen2));

        assert!(
            !expire_owned_generation(&clipboard, gen1, &sha1, seq1).unwrap(),
            "旧代次定时器不得清理最新副本"
        );
        assert_eq!(clipboard.text().as_deref(), Some("same-value"));
        assert!(expire_owned_generation(&clipboard, gen2, &sha2, seq2).unwrap());
        assert_eq!(clipboard.text(), None);
    }

    #[test]
    fn sequence_number_mismatch_preserves_clipboard() {
        let _guard = TEST_STATE_LOCK.lock().unwrap();
        let clipboard = MockClipboard::new();
        let (_, sha256, seq_num) = copy_private_with_backend(&clipboard, "seq-guard").unwrap();
        clipboard.set_sequence_number(seq_num.unwrap().wrapping_add(9));

        assert!(!clipboard
            .clear_if_matching(&sha256, seq_num)
            .unwrap());
        assert_eq!(clipboard.text().as_deref(), Some("seq-guard"));
        assert_eq!(clipboard.clear_count(), 0);
        // 清理全局所有权，避免影响其他测试。
        let _ = clear_if_owned_with_backend(&clipboard, &[]);
    }

    #[test]
    fn busy_clear_keeps_ownership_and_retries_until_success() {
        let _guard = TEST_STATE_LOCK.lock().unwrap();
        let clipboard = MockClipboard::new();
        let (gen, sha256, seq_num) = copy_private_with_backend(&clipboard, "busy-owner").unwrap();

        clipboard.fail_clear_times(1);
        assert!(
            expire_owned_generation(&clipboard, gen, &sha256, seq_num).is_err(),
            "剪贴板被占用时必须返回 Err"
        );
        assert_eq!(
            current_owned_generation(),
            Some(gen),
            "Err 时不得提前丢失所有权"
        );

        clipboard.fail_clear_times(2);
        assert!(
            clear_if_owned_with_backend(
                &clipboard,
                &[Duration::ZERO, Duration::ZERO, Duration::ZERO]
            ),
            "有限短退避后必须成功清空"
        );
        assert_eq!(clipboard.text(), None);
        assert_eq!(clipboard.clear_count(), 1);
        assert_eq!(current_owned_generation(), None);
    }

    #[test]
    fn clear_without_owned_state_is_noop_and_keeps_user_clipboard() {
        let _guard = TEST_STATE_LOCK.lock().unwrap();
        let clipboard = MockClipboard::new();
        clipboard.set_user_text("user-owned-text");
        assert!(!clear_if_owned_with_backend(&clipboard, &[]));
        assert_eq!(clipboard.text().as_deref(), Some("user-owned-text"));
        assert_eq!(clipboard.clear_count(), 0);
        assert_eq!(current_owned_generation(), None);
    }

    /// 真实 Win32 剪贴板端到端烟测（默认忽略，绝不污染宿主机；需显式 `--ignored` 执行）。
    #[cfg(windows)]
    #[test]
    #[ignore = "触碰宿主机真实剪贴板：请以 cargo test -- --ignored win32_real_clipboard_roundtrip_smoke 显式运行"]
    fn win32_real_clipboard_roundtrip_smoke() {
        let _guard = TEST_STATE_LOCK.lock().unwrap();
        let text = format!("anchor-vault-smoke-{}", std::process::id());
        let sha256 = copy_private(&text, 30).expect("write private clipboard");
        assert_eq!(sha256, crypto::sha256_hex(text.as_bytes()));
        assert!(
            win32::unicode_text_available(),
            "写入后 CF_UNICODETEXT 必须可读"
        );
        let readback = win32::read_unicode_text()
            .expect("read clipboard")
            .expect("unicode text present");
        assert_eq!(readback.as_str(), text);
        assert!(clear_if_owned(), "绑定所有者后必须能原子清空");
        assert_eq!(
            win32::read_unicode_text().expect("read after clear"),
            None
        );
    }
}
