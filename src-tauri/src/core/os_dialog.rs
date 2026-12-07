//! 零新 crate 原生系统文件/目录选择器与资源管理器定位。
//!
//! 安全边界：
//! * Windows 平台仅使用标准系统 DLL FFI（`comdlg32.dll` / `shell32.dll` / `ole32.dll`），
//!   零新增 Cargo 依赖、零 DPAPI、零网络访问；
//! * `reveal_in_folder` 必须先 `fs::canonicalize` 校验目标存在，剔除 `\\?\` 前缀并禁用引号与控制字符，
//!   直接拉起 `%SystemRoot%\explorer.exe`（严禁经 `cmd /c` 拼接命令行）；
//! * 非 Windows 平台统一返回结构化 `OsDialogError::Unsupported`。

use std::fs;
use std::path::{Path, PathBuf};

use crate::ipc::{
    FileDialogFilter, IpcError, IpcErrorCode, PickFileRequest, PickFolderRequest, PickPathResponse,
    RevealInFolderRequest, RevealInFolderResponse, SaveFileRequest,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OsDialogError {
    #[cfg_attr(windows, allow(dead_code))]
    #[error("native OS dialog is unsupported on this platform")]
    Unsupported,
    #[error("invalid dialog argument: {0}")]
    InvalidArgument(String),
    #[error("target path does not exist: {0}")]
    NotFound(String),
    #[error("native dialog failed: {0}")]
    Failed(String),
}

impl From<OsDialogError> for IpcError {
    fn from(err: OsDialogError) -> Self {
        match err {
            OsDialogError::Unsupported => IpcError {
                code: IpcErrorCode::NotImplemented,
                message: err.to_string(),
                detail: Some("unsupported".to_string()),
            },
            OsDialogError::InvalidArgument(msg) => IpcError::invalid_argument(msg),
            OsDialogError::NotFound(msg) => IpcError::not_found(msg),
            OsDialogError::Failed(msg) => IpcError::storage(msg),
        }
    }
}

pub fn pick_file(request: &PickFileRequest) -> Result<PickPathResponse, OsDialogError> {
    #[cfg(windows)]
    {
        win32::pick_file(request)
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err(OsDialogError::Unsupported)
    }
}

pub fn save_file(request: &SaveFileRequest) -> Result<PickPathResponse, OsDialogError> {
    #[cfg(windows)]
    {
        win32::save_file(request)
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err(OsDialogError::Unsupported)
    }
}

pub fn pick_folder(request: &PickFolderRequest) -> Result<PickPathResponse, OsDialogError> {
    #[cfg(windows)]
    {
        win32::pick_folder(request)
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err(OsDialogError::Unsupported)
    }
}

pub fn reveal_in_folder(
    request: &RevealInFolderRequest,
) -> Result<RevealInFolderResponse, OsDialogError> {
    let canonical = validate_reveal_target(&request.path)?;
    #[cfg(windows)]
    {
        win32::reveal_in_explorer(&canonical)?;
        Ok(RevealInFolderResponse {
            revealed: true,
            canonical_path: canonical,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = canonical;
        Err(OsDialogError::Unsupported)
    }
}

// ---------------------------------------------------------------------------
// 跨平台纯逻辑校验与编码辅助（单测覆盖，不拉起系统模态框）
// ---------------------------------------------------------------------------

fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

pub fn validate_reveal_target(raw_path: &str) -> Result<String, OsDialogError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(OsDialogError::InvalidArgument("路径不得为空".to_string()));
    }
    if trimmed.contains('\0')
        || trimmed.contains('"')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(OsDialogError::InvalidArgument(
            "路径包含非法字符（NUL / 引号 / 换行）".to_string(),
        ));
    }
    let candidate = PathBuf::from(trimmed);
    if !candidate.exists() {
        return Err(OsDialogError::NotFound(format!(
            "目标路径不存在: {trimmed}"
        )));
    }
    let canonical = fs::canonicalize(&candidate)
        .map_err(|err| OsDialogError::NotFound(format!("规范化路径失败: {err}")))?;
    let clean = strip_verbatim_prefix(&canonical.to_string_lossy());
    if clean.contains('\0') || clean.contains('"') || clean.contains('\r') || clean.contains('\n') {
        return Err(OsDialogError::InvalidArgument(
            "规范化路径包含非法字符".to_string(),
        ));
    }
    Ok(clean)
}

pub fn build_explorer_raw_arg(canonical_path: &str) -> Result<String, OsDialogError> {
    if canonical_path.trim().is_empty()
        || canonical_path.contains('\0')
        || canonical_path.contains('"')
        || canonical_path.contains('\r')
        || canonical_path.contains('\n')
    {
        return Err(OsDialogError::InvalidArgument(
            "explorer 参数路径非法".to_string(),
        ));
    }
    let path = Path::new(canonical_path);
    if path.parent().is_none() {
        Ok(format!("\"{canonical_path}\""))
    } else {
        Ok(format!("/select,\"{canonical_path}\""))
    }
}

pub fn sanitize_default_file_name(raw: Option<&str>) -> Result<Option<String>, OsDialogError> {
    let Some(name) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains('"')
        || name.contains('\r')
        || name.contains('\n')
        || name == "."
        || name == ".."
    {
        return Err(OsDialogError::InvalidArgument(
            "default_file_name 只能是纯文件名，不得含路径分隔符或特殊控制符".to_string(),
        ));
    }
    Ok(Some(name.to_string()))
}

pub fn sanitize_extension(raw: &str) -> Result<String, OsDialogError> {
    let ext = raw.trim().trim_start_matches('.').trim_start_matches("*.");
    if ext.is_empty()
        || !ext
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return Err(OsDialogError::InvalidArgument(format!(
            "扩展名过滤器非法: {raw}"
        )));
    }
    Ok(ext.to_ascii_lowercase())
}

pub fn build_filter_utf16(filters: &[FileDialogFilter]) -> Result<Vec<u16>, OsDialogError> {
    let mut wide = Vec::new();
    for filter in filters {
        let label = filter.name.trim();
        if label.is_empty() || label.contains('\0') {
            return Err(OsDialogError::InvalidArgument(
                "过滤器名称不得为空或包含 NUL".to_string(),
            ));
        }
        if filter.extensions.is_empty() {
            return Err(OsDialogError::InvalidArgument(format!(
                "过滤器 `{label}` 至少需要一个扩展名"
            )));
        }
        let mut patterns = Vec::with_capacity(filter.extensions.len());
        for raw_ext in &filter.extensions {
            if raw_ext.trim() == "*" || raw_ext.trim() == "*.*" {
                patterns.push("*.*".to_string());
            } else {
                patterns.push(format!("*.{}", sanitize_extension(raw_ext)?));
            }
        }
        let pattern_str = patterns.join(";");
        let display = format!("{label} ({pattern_str})");
        wide.extend(display.encode_utf16());
        wide.push(0);
        wide.extend(pattern_str.encode_utf16());
        wide.push(0);
    }
    if wide.is_empty() {
        wide.extend("All Files (*.*)".encode_utf16());
        wide.push(0);
        wide.extend("*.*".encode_utf16());
        wide.push(0);
    }
    wide.push(0);
    Ok(wide)
}

fn to_wide_nul(value: &str) -> Result<Vec<u16>, OsDialogError> {
    if value.contains('\0') {
        return Err(OsDialogError::InvalidArgument("字符串不得包含 NUL".to_string()));
    }
    let mut out: Vec<u16> = value.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

fn normalize_optional_dir(raw: Option<&str>) -> Result<Option<String>, OsDialogError> {
    let Some(dir) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if dir.contains('\0') {
        return Err(OsDialogError::InvalidArgument("初始目录不得包含 NUL".to_string()));
    }
    let path = Path::new(dir);
    if path.is_dir() {
        Ok(Some(strip_verbatim_prefix(
            &fs::canonicalize(path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| dir.to_string()),
        )))
    } else {
        Ok(None)
    }
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::ptr;

    type Bool = i32;
    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Handle = *mut c_void;
    type Hresult = i32;

    const MAX_FILE_BUF: usize = 4096;
    const MAX_PATH_BUF: usize = 260;

    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;
    const BFFM_INITIALIZED: u32 = 1;
    const BFFM_SETSELECTIONW: u32 = 0x0400 + 103;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const S_OK: Hresult = 0;
    const S_FALSE: Hresult = 1;

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: Hwnd,
        h_instance: Hinstance,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *const c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    type BffCallback = Option<unsafe extern "system" fn(Hwnd, u32, isize, isize) -> i32>;

    #[repr(C)]
    struct BrowseInfoW {
        hwnd_owner: Hwnd,
        pidl_root: *const c_void,
        psz_display_name: *mut u16,
        lpsz_title: *const u16,
        ul_flags: u32,
        lpfn: BffCallback,
        l_param: isize,
        i_image: i32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> Bool;
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> Bool;
        fn CommDlgExtendedError() -> u32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHBrowseForFolderW(bi: *mut BrowseInfoW) -> *mut c_void;
        fn SHGetPathFromIDListW(pidl: *const c_void, psz_path: *mut u16) -> Bool;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> Hresult;
        fn CoUninitialize();
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "user32")]
    extern "system" {
        fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    }

    fn decode_wide_nul_terminated(buf: &[u16]) -> String {
        let len = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub(super) fn pick_file(request: &PickFileRequest) -> Result<PickPathResponse, OsDialogError> {
        let filter_wide = build_filter_utf16(&request.filters)?;
        let title_wide = request.title.as_deref().map(to_wide_nul).transpose()?;
        let initial_dir_wide = normalize_optional_dir(request.default_dir.as_deref())?
            .as_deref()
            .map(to_wide_nul)
            .transpose()?;
        let mut file_buf = vec![0u16; MAX_FILE_BUF];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: ptr::null_mut(),
            h_instance: ptr::null_mut(),
            lpstr_filter: filter_wide.as_ptr(),
            lpstr_custom_filter: ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: initial_dir_wide
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            lpstr_title: title_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: ptr::null(),
            l_cust_data: 0,
            lpfn_hook: ptr::null(),
            lp_template_name: ptr::null(),
            pv_reserved: ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        // SAFETY: `ofn` 与所有指向的 UTF-16 缓冲区在调用期间均保持有效且以 NUL 结尾。
        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let selected = decode_wide_nul_terminated(&file_buf);
            if selected.is_empty() {
                return Ok(PickPathResponse {
                    path: None,
                    cancelled: true,
                });
            }
            return Ok(PickPathResponse {
                path: Some(selected),
                cancelled: false,
            });
        }
        // SAFETY: 读取当前线程最近一次 Common Dialog 错误码；0 表示用户取消。
        let code = unsafe { CommDlgExtendedError() };
        if code == 0 {
            Ok(PickPathResponse {
                path: None,
                cancelled: true,
            })
        } else {
            Err(OsDialogError::Failed(format!(
                "GetOpenFileNameW 失败 (CommDlgExtendedError=0x{code:04x})"
            )))
        }
    }

    pub(super) fn save_file(request: &SaveFileRequest) -> Result<PickPathResponse, OsDialogError> {
        let filter_wide = build_filter_utf16(&request.filters)?;
        let title_wide = request.title.as_deref().map(to_wide_nul).transpose()?;
        let initial_dir_wide = normalize_optional_dir(request.default_dir.as_deref())?
            .as_deref()
            .map(to_wide_nul)
            .transpose()?;
        let def_ext_wide = request
            .default_extension
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(sanitize_extension)
            .transpose()?
            .as_deref()
            .map(to_wide_nul)
            .transpose()?;

        let mut file_buf = vec![0u16; MAX_FILE_BUF];
        if let Some(default_name) =
            sanitize_default_file_name(request.default_file_name.as_deref())?
        {
            let name_wide: Vec<u16> = default_name.encode_utf16().collect();
            let copy_len = name_wide.len().min(MAX_FILE_BUF - 1);
            file_buf[..copy_len].copy_from_slice(&name_wide[..copy_len]);
        }

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: ptr::null_mut(),
            h_instance: ptr::null_mut(),
            lpstr_filter: filter_wide.as_ptr(),
            lpstr_custom_filter: ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: initial_dir_wide
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            lpstr_title: title_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            l_cust_data: 0,
            lpfn_hook: ptr::null(),
            lp_template_name: ptr::null(),
            pv_reserved: ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        // SAFETY: `ofn` 与所有指向的 UTF-16 缓冲区在调用期间均保持有效且以 NUL 结尾。
        let ok = unsafe { GetSaveFileNameW(&mut ofn) };
        if ok != 0 {
            let selected = decode_wide_nul_terminated(&file_buf);
            if selected.is_empty() {
                return Ok(PickPathResponse {
                    path: None,
                    cancelled: true,
                });
            }
            return Ok(PickPathResponse {
                path: Some(selected),
                cancelled: false,
            });
        }
        // SAFETY: 读取当前线程最近一次 Common Dialog 错误码；0 表示用户取消。
        let code = unsafe { CommDlgExtendedError() };
        if code == 0 {
            Ok(PickPathResponse {
                path: None,
                cancelled: true,
            })
        } else {
            Err(OsDialogError::Failed(format!(
                "GetSaveFileNameW 失败 (CommDlgExtendedError=0x{code:04x})"
            )))
        }
    }

    unsafe extern "system" fn browse_folder_callback(
        hwnd: Hwnd,
        msg: u32,
        _lparam: isize,
        data: isize,
    ) -> i32 {
        if msg == BFFM_INITIALIZED && data != 0 {
            SendMessageW(hwnd, BFFM_SETSELECTIONW, 1, data);
        }
        0
    }

    pub(super) fn pick_folder(request: &PickFolderRequest) -> Result<PickPathResponse, OsDialogError> {
        let title_wide = request.title.as_deref().map(to_wide_nul).transpose()?;
        let initial_dir_wide = normalize_optional_dir(request.default_dir.as_deref())?
            .as_deref()
            .map(to_wide_nul)
            .transpose()?;
        let mut display_buf = vec![0u16; MAX_PATH_BUF];

        // SAFETY: 在当前 blocking 线程初始化 STA COM（若已初始化则返回 RPC_E_CHANGED_MODE，可安全跳过 CoUninitialize）。
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        let should_uninit = hr == S_OK || hr == S_FALSE;

        let mut bi = BrowseInfoW {
            hwnd_owner: ptr::null_mut(),
            pidl_root: ptr::null(),
            psz_display_name: display_buf.as_mut_ptr(),
            lpsz_title: title_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
            lpfn: initial_dir_wide
                .as_ref()
                .map(|_| browse_folder_callback as unsafe extern "system" fn(Hwnd, u32, isize, isize) -> i32),
            l_param: initial_dir_wide
                .as_ref()
                .map_or(0, |v| v.as_ptr() as isize),
            i_image: 0,
        };

        // SAFETY: `bi` 与缓冲区在模态框生命周期内保持有效，返回的 PIDL 用 `CoTaskMemFree` 释放。
        let pidl = unsafe { SHBrowseForFolderW(&mut bi) };
        let response = if pidl.is_null() {
            Ok(PickPathResponse {
                path: None,
                cancelled: true,
            })
        } else {
            let mut path_buf = vec![0u16; MAX_FILE_BUF];
            // SAFETY: `pidl` 非空且有效。
            let ok = unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) };
            // SAFETY: `SHBrowseForFolderW` 返回的 PIDL 必须由 `CoTaskMemFree` 释放。
            unsafe { CoTaskMemFree(pidl) };
            if ok != 0 {
                let selected = decode_wide_nul_terminated(&path_buf);
                if selected.is_empty() {
                    Ok(PickPathResponse {
                        path: None,
                        cancelled: true,
                    })
                } else {
                    Ok(PickPathResponse {
                        path: Some(selected),
                        cancelled: false,
                    })
                }
            } else {
                Err(OsDialogError::Failed("所选项目不是有效文件系统目录".to_string()))
            }
        };

        if should_uninit {
            // SAFETY: 与本次 `CoInitializeEx` S_OK/S_FALSE 配对释放。
            unsafe { CoUninitialize() };
        }
        response
    }

    pub(super) fn reveal_in_explorer(canonical_path: &str) -> Result<(), OsDialogError> {
        let raw_arg = build_explorer_raw_arg(canonical_path)?;
        let explorer = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .map(|root| root.join("explorer.exe"))
            .filter(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("explorer.exe"));
        Command::new(explorer)
            .raw_arg(raw_arg)
            .spawn()
            .map_err(|err| OsDialogError::Failed(format!("启动资源管理器失败: {err}")))?;
        Ok(())
    }

    #[allow(dead_code)]
    const _: fn() = || {
        let _ = std::mem::size_of::<Handle>();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_encoding_produces_double_nul_pairs_and_rejects_bad_extensions() {
        let wide = build_filter_utf16(&[FileDialogFilter {
            name: "Import Files".to_string(),
            extensions: vec![".csv".to_string(), "1pux".to_string()],
        }])
        .unwrap();
        assert!(wide.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&wide);
        assert!(decoded.contains("Import Files (*.csv;*.1pux)\0*.csv;*.1pux\0\0"));

        let default_wide = build_filter_utf16(&[]).unwrap();
        assert!(default_wide.ends_with(&[0, 0]));

        assert!(build_filter_utf16(&[FileDialogFilter {
            name: "Bad".to_string(),
            extensions: vec!["csv;exe".to_string()],
        }])
        .is_err());
        assert!(build_filter_utf16(&[FileDialogFilter {
            name: "".to_string(),
            extensions: vec!["csv".to_string()],
        }])
        .is_err());
    }

    #[test]
    fn default_filename_rejects_path_traversal_and_separators() {
        assert_eq!(
            sanitize_default_file_name(Some("  vault_failed.csv  ")).unwrap(),
            Some("vault_failed.csv".to_string())
        );
        assert!(sanitize_default_file_name(Some("../evil.csv")).is_err());
        assert!(sanitize_default_file_name(Some("sub\\evil.csv")).is_err());
        assert!(sanitize_default_file_name(Some("bad\"quote.csv")).is_err());
    }

    #[test]
    fn reveal_target_canonicalizes_and_blocks_missing_or_injection_chars() {
        assert!(validate_reveal_target("").is_err());
        assert!(validate_reveal_target("C:\\bad\"path.csv").is_err());
        assert!(validate_reveal_target("C:\\nonexistent_anchor_vault_123456.txt").is_err());

        let temp = std::env::temp_dir().join(format!(
            "av-os-dialog-test-{}.txt",
            std::process::id()
        ));
        fs::write(&temp, b"ok").unwrap();
        let canonical = validate_reveal_target(&temp.to_string_lossy()).unwrap();
        assert!(!canonical.starts_with(r"\\?\"));
        let arg = build_explorer_raw_arg(&canonical).unwrap();
        assert!(arg.starts_with("/select,\""));
        assert!(arg.ends_with('"'));
        let _ = fs::remove_file(&temp);
    }

    #[test]
    fn unsupported_error_maps_to_structured_ipc_error() {
        let ipc: IpcError = OsDialogError::Unsupported.into();
        assert_eq!(ipc.code, IpcErrorCode::NotImplemented);
        assert_eq!(ipc.detail.as_deref(), Some("unsupported"));
    }
}
