//! Windows 隐私剪贴板护栏（P1B）。
//!
//! 设计要点：
//! * 只写 `CF_UNICODETEXT`，同时注册并写入三个 Windows 隐私格式：
//!   `ExcludeClipboardContentFromMonitorProcessing`（DWORD 1）、
//!   `CanIncludeInClipboardHistory`（DWORD 0）、
//!   `CanUploadContentToCloudClipboard`（DWORD 0）。
//! * 内存中只保留明文 SHA-256，不保留明文引用；
//! * TTL 到期清理前先读取当前剪贴板并比对 SHA-256，只有内容仍属于本应用
//!   写入时才清空，绝不误删用户后来复制的新内容；
//! * 全部 Win32 调用通过 `extern "system"` 直连 `user32` / `kernel32`，
//!   不引入任何第三方剪贴板 crate。

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::core::crypto;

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
pub fn clear_if_unchanged(
    backend: &dyn ClipboardBackend,
    expected_sha256: &str,
) -> Result<bool, ClipboardError> {
    match backend.read_text()? {
        Some(current) => {
            if crypto::sha256_hex(current.as_bytes()) == expected_sha256 {
                backend.clear()?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        None => Ok(false),
    }
}

/// 当前仍由本应用持有的剪贴板内容摘要；`None` 表示无主。
static OWNED_SHA256: Mutex<Option<String>> = Mutex::new(None);
static NATIVE: NativeClipboard = NativeClipboard;

/// 生产入口：写入隐私剪贴板、登记所有权并按 TTL 调度后台清理。
pub fn copy_private(text: &str, ttl_secs: u64) -> Result<String, ClipboardError> {
    let sha256 = write_private(&NATIVE, text)?;
    if let Ok(mut guard) = OWNED_SHA256.lock() {
        *guard = Some(sha256.clone());
    }
    schedule_clear(sha256.clone(), ttl_secs);
    Ok(sha256)
}

/// 锁定金库时同步清理：只有剪贴板内容仍是本应用写入的才清空。
///
/// 返回 `true` 表示已清空。
pub fn clear_if_owned() -> bool {
    let expected = match OWNED_SHA256.lock() {
        Ok(mut guard) => guard.take(),
        Err(_) => None,
    };
    match expected {
        Some(sha256) => clear_if_unchanged(&NATIVE, &sha256).unwrap_or(false),
        None => false,
    }
}

fn schedule_clear(sha256: String, ttl_secs: u64) {
    let ttl_secs = ttl_secs.max(1);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(ttl_secs));
        let still_owned = OWNED_SHA256
            .lock()
            .map(|guard| guard.as_deref() == Some(sha256.as_str()))
            .unwrap_or(false);
        if !still_owned {
            return;
        }
        if clear_if_unchanged(&NATIVE, &sha256).unwrap_or(false) {
            if let Ok(mut guard) = OWNED_SHA256.lock() {
                if guard.as_deref() == Some(sha256.as_str()) {
                    *guard = None;
                }
            }
        }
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
        win32::with_clipboard(|| {
            win32::empty_clipboard()?;
            // 先写隐私格式，再写文本，避免历史/云同步监听器在文本落板瞬间
            // 抢在排除标记之前捕获内容。
            win32::set_dword_format("ExcludeClipboardContentFromMonitorProcessing", 1)?;
            win32::set_dword_format("CanIncludeInClipboardHistory", 0)?;
            win32::set_dword_format("CanUploadContentToCloudClipboard", 0)?;
            win32::set_unicode_text(text)
        })
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, ClipboardError> {
        win32::with_clipboard(win32::read_unicode_text)
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        win32::with_clipboard(win32::empty_clipboard)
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

    use zeroize::Zeroizing;

    use super::ClipboardError;

    type Bool = i32;
    type Uint = u32;
    type Handle = *mut c_void;

    const CF_UNICODETEXT: Uint = 13;
    const GMEM_MOVEABLE: Uint = 0x0002;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(owner: Handle) -> Bool;
        fn CloseClipboard() -> Bool;
        fn EmptyClipboard() -> Bool;
        fn IsClipboardFormatAvailable(format: Uint) -> Bool;
        fn GetClipboardData(format: Uint) -> Handle;
        fn SetClipboardData(format: Uint, data: Handle) -> Handle;
        fn RegisterClipboardFormatW(name: *const u16) -> Uint;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: Uint, bytes: usize) -> Handle;
        fn GlobalLock(handle: Handle) -> *mut c_void;
        fn GlobalUnlock(handle: Handle) -> Bool;
        fn GlobalSize(handle: Handle) -> usize;
        fn GlobalFree(handle: Handle) -> Handle;
    }

    pub(super) fn with_clipboard<T>(
        operation: impl FnOnce() -> Result<T, ClipboardError>,
    ) -> Result<T, ClipboardError> {
        let mut last_error = ClipboardError::Unavailable("剪贴板被其他进程占用".to_string());
        for _ in 0..10 {
            // SAFETY: 空窗口句柄是 `OpenClipboard` 文档允许的当前任务所有者。
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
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
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Err(last_error)
    }

    pub(super) fn empty_clipboard() -> Result<(), ClipboardError> {
        // SAFETY: 调用方已通过 `with_clipboard` 持有剪贴板锁。
        if unsafe { EmptyClipboard() } == 0 {
            return Err(ClipboardError::Io("EmptyClipboard 失败".to_string()));
        }
        Ok(())
    }

    pub(super) fn set_unicode_text(text: &str) -> Result<(), ClipboardError> {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.push(0);
        let bytes = unsafe {
            std::slice::from_raw_parts(units.as_ptr() as *const u8, units.len() * 2)
        };
        let handle = alloc_hglobal(bytes)?;
        // SAFETY: 调用方持有剪贴板锁；成功后所有权移交系统。
        let stored = unsafe { SetClipboardData(CF_UNICODETEXT, handle) };
        if stored.is_null() {
            // SAFETY: 移交失败，句柄仍归本函数所有。
            unsafe {
                let _ = GlobalFree(handle);
            }
            return Err(ClipboardError::Io(
                "SetClipboardData(CF_UNICODETEXT) 失败".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn set_dword_format(name: &str, value: u32) -> Result<(), ClipboardError> {
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        wide.push(0);
        // SAFETY: 名称以 NUL 结尾且在调用期间保持有效。
        let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if format == 0 {
            return Err(ClipboardError::Io(format!(
                "RegisterClipboardFormatW({name}) 失败"
            )));
        }
        let bytes = value.to_le_bytes();
        let handle = alloc_hglobal(&bytes)?;
        // SAFETY: 调用方持有剪贴板锁；成功后所有权移交系统。
        let stored = unsafe { SetClipboardData(format, handle) };
        if stored.is_null() {
            // SAFETY: 移交失败，句柄仍归本函数所有。
            unsafe {
                let _ = GlobalFree(handle);
            }
            return Err(ClipboardError::Io(format!(
                "SetClipboardData({name}) 失败"
            )));
        }
        Ok(())
    }

    pub(super) fn read_unicode_text() -> Result<Option<Zeroizing<String>>, ClipboardError> {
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
        let mut units = Vec::with_capacity(unit_len);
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

    fn alloc_hglobal(bytes: &[u8]) -> Result<Handle, ClipboardError> {
        if bytes.is_empty() {
            return Err(ClipboardError::Io("拒绝写入空剪贴板载荷".to_string()));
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
}

// ---------------------------------------------------------------------------
// 单元测试：可注入 Mock，绝不触碰真实系统剪贴板
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) struct MockClipboard {
    text: Mutex<Option<String>>,
    formats: Mutex<Vec<(String, u32)>>,
    clear_count: Mutex<u32>,
}

#[cfg(test)]
impl MockClipboard {
    pub(crate) fn new() -> Self {
        Self {
            text: Mutex::new(None),
            formats: Mutex::new(Vec::new()),
            clear_count: Mutex::new(0),
        }
    }

    pub(crate) fn set_user_text(&self, text: &str) {
        *self.text.lock().unwrap() = Some(text.to_string());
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
        *self.text.lock().unwrap() = None;
        *self.clear_count.lock().unwrap() += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
