//! Phase 3B · 零外连 `.avdelta` 增量同步。
//!
//! 该模块只使用本地文件系统与既有 `ColdStore` / SQLCipher 能力，不引入任何
//! 网络依赖。所有外部输入路径、文件名与同步载荷均在进入业务逻辑前完成
//! 严格白名单校验；同步目录与读写目标逐级拒绝符号链接/Windows 重解析点。

pub mod delta;
pub mod engine;
pub mod identity;
pub mod lan_pair;
pub mod webdav;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use crate::core::crypto;
use crate::ipc::IpcError;

pub(crate) const SYNC_DIRS: [&str; 3] = ["peers", "deltas", "blobs"];

/// 同步目录允许的最大单文件字节数（防内存炸弹）。
pub(crate) const MAX_DELTA_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_PEER_BYTES: u64 = 64 * 1024;

/// 仅标准 Cloud Files 过滤标签（`IO_REPARSE_TAG_CLOUD` 及 `CLOUD_1..CLOUD_F`，共 16 个）
/// 允许按普通目录/文件处理；其余标签（symlink / mount point / 未知）一律拦截（Fail-Closed）。
pub(crate) fn reparse_tag_is_blocked(tag: u32) -> bool {
    (tag & !0x0000_F000u32) != 0x9000_001A
}

#[cfg(windows)]
fn read_reparse_tag(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` 是以 NUL 结尾且无内嵌 NUL 的 UTF-16 路径；`data` 为有效可写缓冲区。
    let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut data) }.ok()?;
    if handle == INVALID_HANDLE_VALUE || handle.0.is_null() {
        return None;
    }
    // SAFETY: `handle` 来自成功的 FindFirstFileW，必须关闭一次；关闭结果不影响已读出的标签。
    let _ = unsafe { FindClose(handle) };
    Some(data.dwReserved0)
}

#[cfg(windows)]
pub(crate) fn metadata_is_reparse(path: &Path, metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    // 无重解析点属性：零系统调用快速路径。
    if metadata.file_attributes() & 0x400 == 0 {
        return false;
    }
    // 有 0x400 属性才读取 Reparse Tag；读取失败一律按重解析点拦截。
    read_reparse_tag(path).is_none_or(reparse_tag_is_blocked)
}

#[cfg(not(windows))]
pub(crate) fn metadata_is_reparse(_path: &Path, metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// 打开句柄后的属性/重解析标签白名单：要求类型精确匹配，重解析点仅复用既有 Cloud Files 放行策略。
#[cfg(any(windows, test))]
pub(crate) fn handle_attributes_are_allowed(
    attributes: u32,
    reparse_tag: u32,
    expect_directory: bool,
) -> bool {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_DEVICE: u32 = 0x40;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if attributes & FILE_ATTRIBUTE_DEVICE != 0 {
        return false;
    }
    if (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != expect_directory {
        return false;
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return !reparse_tag_is_blocked(reparse_tag);
    }
    true
}

/// 句柄最终路径必须位于预期 canonical 根或其子路径下；拒绝 `..`/相对与空根。
#[cfg(any(windows, test))]
pub(crate) fn windows_final_path_within_root(final_path: &Path, canonical_root: &Path) -> bool {
    fn normalize(raw: &str) -> Option<String> {
        if raw.is_empty() || raw.contains('\0') {
            return None;
        }
        let mut path = raw.replace('/', "\\");
        if let Some(rest) = path.strip_prefix("\\\\?\\UNC\\") {
            path = format!("\\\\{rest}");
        } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
            path = rest.to_string();
        } else if let Some(rest) = path.strip_prefix("\\??\\") {
            path = rest.to_string();
        } else if let Some(rest) = path.strip_prefix("\\\\.\\") {
            path = rest.to_string();
        }
        if path.split('\\').any(|segment| segment == "." || segment == "..") {
            return None;
        }
        let trimmed = path.trim_end_matches('\\');
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed.to_ascii_lowercase())
    }

    let final_norm = normalize(&final_path.to_string_lossy());
    let root_norm = normalize(&canonical_root.to_string_lossy());
    let (Some(final_norm), Some(root_norm)) = (final_norm, root_norm) else {
        return false;
    };
    final_norm == root_norm
        || final_norm
            .strip_prefix(&root_norm)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(windows)]
mod win32_handle {
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, FileDispositionInfo, DELETE, FILE_ATTRIBUTE_TAG_INFO,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_RENAME_INFO,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE, SetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    };

    use super::{handle_attributes_are_allowed, windows_final_path_within_root};
    use crate::ipc::IpcError;

    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSetInformationFile(
            file_handle: *mut core::ffi::c_void,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut core::ffi::c_void,
            length: u32,
            file_information_class: u32,
        ) -> i32;
    }

    fn final_path_by_handle(handle: HANDLE, label: &Path) -> Result<PathBuf, IpcError> {
        let mut capacity = 512usize;
        loop {
            let mut buffer = vec![0u16; capacity];
            // SAFETY: handle 为有效文件句柄；buffer 可写且长度为 capacity。
            let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buffer, FILE_NAME_NORMALIZED) };
            if len == 0 {
                return Err(IpcError::storage(format!(
                    "同步句柄最终路径查询失败: {}",
                    label.display()
                )));
            }
            let len = len as usize;
            if len < capacity {
                let end = buffer[..len]
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(len);
                if end == 0 {
                    return Err(IpcError::storage(format!(
                        "同步句柄最终路径为空: {}",
                        label.display()
                    )));
                }
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..end])));
            }
            if len > 32_768 {
                return Err(IpcError::storage(format!(
                    "同步句柄最终路径过长: {}",
                    label.display()
                )));
            }
            capacity = len.saturating_add(1);
        }
    }

    pub(super) fn validate_open_handle(
        file: &File,
        canonical_root: &Path,
        label: &Path,
        expect_directory: bool,
    ) -> Result<(), IpcError> {
        let handle = HANDLE(file.as_raw_handle());
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: handle 有效；tag_info 与 FileAttributeTagInfo 输出结构匹配。
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                &mut tag_info as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|err| {
            IpcError::storage(format!("同步句柄属性复核失败: {} ({err})", label.display()))
        })?;
        if !handle_attributes_are_allowed(
            tag_info.FileAttributes,
            tag_info.ReparseTag,
            expect_directory,
        ) {
            return Err(IpcError::invalid_argument(format!(
                "同步路径句柄为重解析点或非法类型: {}",
                label.display()
            )));
        }
        let final_path = final_path_by_handle(handle, label)?;
        if !windows_final_path_within_root(&final_path, canonical_root) {
            return Err(IpcError::invalid_argument(format!(
                "同步路径句柄最终路径越出同步根: {}",
                label.display()
            )));
        }
        Ok(())
    }

    pub(super) fn create_temp_file(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .access_mode(
                GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0 | SYNCHRONIZE.0,
            )
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .open(path)
    }

    pub(super) fn open_validated_directory(
        path: &Path,
        canonical_root: &Path,
    ) -> Result<File, IpcError> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .map_err(|err| IpcError::storage(format!("同步父目录句柄打开失败: {err}")))?;
        validate_open_handle(&dir, canonical_root, path, true)?;
        Ok(dir)
    }

    pub(super) fn discard_open_file(file: &File) {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: file 为带 DELETE 权限的临时文件句柄；info 字段与请求类匹配。
        unsafe {
            let _ = SetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                FileDispositionInfo,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
    }

    pub(super) fn rename_open_file_over(
        temp_file: &File,
        parent_dir: &File,
        target_name: &str,
    ) -> Result<(), IpcError> {
        let name: Vec<u16> = OsStr::new(target_name).encode_wide().collect();
        if name.is_empty() || name.contains(&0) {
            return Err(IpcError::invalid_argument("同步文件发布名非法"));
        }
        let name_bytes = name.len() * 2;
        let buffer_size = std::mem::size_of::<FILE_RENAME_INFO>() + name_bytes;
        let words = buffer_size.div_ceil(std::mem::size_of::<u64>());
        let mut storage = vec![0u64; words];
        let info = storage.as_mut_ptr() as *mut FILE_RENAME_INFO;
        // SAFETY: storage 按 8 字节对齐且足够容纳 FILE_RENAME_INFO 与文件名；
        // 源句柄已按句柄复核、父目录句柄已复核位于同步根内，目标仅使用单层文件名；
        // FileRenameInformation(10) 是 Windows 以目录句柄为根的原生重命名接口。
        let result = unsafe {
            info.write(FILE_RENAME_INFO::default());
            (*info).Anonymous.ReplaceIfExists = true;
            (*info).RootDirectory = HANDLE(parent_dir.as_raw_handle());
            (*info).FileNameLength = name_bytes as u32;
            let dst = std::ptr::addr_of_mut!((*info).FileName) as *mut u16;
            std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
            let mut io_status = IoStatusBlock {
                status: 0,
                information: 0,
            };
            NtSetInformationFile(
                temp_file.as_raw_handle(),
                &mut io_status,
                info as *mut core::ffi::c_void,
                buffer_size as u32,
                10,
            )
        };
        if result < 0 {
            return Err(IpcError::storage(format!(
                "发布同步文件失败: NTSTATUS {result:#010X}"
            )));
        }
        Ok(())
    }
}

pub(crate) const DRIVE_UNKNOWN: u32 = 0;
pub(crate) const DRIVE_NO_ROOT_DIR: u32 = 1;
pub(crate) const DRIVE_REMOVABLE: u32 = 2;
pub(crate) const DRIVE_FIXED: u32 = 3;
pub(crate) const DRIVE_REMOTE: u32 = 4;
pub(crate) const DRIVE_CDROM: u32 = 5;
pub(crate) const DRIVE_RAMDISK: u32 = 6;

#[cfg(windows)]
mod win32_drive {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }

    pub(super) fn query_drive_type(root: &str) -> u32 {
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` 是以 NUL 结尾的有效 UTF-16 盘符根字符串，仅在同步调用期内借用。
        unsafe { GetDriveTypeW(wide.as_ptr()) }
    }
}

/// 纯字符串拦截 UNC 共享路径与 Windows 设备命名空间路径，绝不触碰任何文件系统/SMB 探测。
pub(crate) fn reject_unc_or_device_prefix(raw: &str) -> Result<(), IpcError> {
    if raw.starts_with("//") || raw.starts_with(r"\/") || raw.starts_with(r"/\") {
        return Err(IpcError::invalid_argument(
            "同步目录禁止使用 UNC 网络共享路径，必须位于本机磁盘（由 Syncthing/NAS/iCloud 客户端负责本机同步）",
        ));
    }
    let slash_norm = raw.replace('/', "\\");
    let lower = slash_norm.to_ascii_lowercase();
    if lower == r"\\?\unc" || lower.starts_with(r"\\?\unc\") {
        return Err(IpcError::invalid_argument(
            "同步目录禁止使用 UNC 网络共享路径，必须位于本机磁盘（由 Syncthing/NAS/iCloud 客户端负责本机同步）",
        ));
    }
    if lower == r"\\." || lower.starts_with(r"\\.\") {
        return Err(IpcError::invalid_argument(
            "同步目录禁止使用 Windows 设备命名空间路径（\\\\.\\），必须位于本机磁盘",
        ));
    }
    if lower == r"\\?" || lower.starts_with(r"\\?\") {
        // 仅允许 `fs::canonicalize` 返回的本机盘符 verbatim 路径 `\\?\X:\...`。
        let bytes = raw.as_bytes();
        let valid_local_verbatim = bytes.len() >= 7
            && raw.starts_with(r"\\?\")
            && bytes[4].is_ascii_alphabetic()
            && bytes[5] == b':'
            && bytes[6] == b'\\';
        if !valid_local_verbatim {
            return Err(IpcError::invalid_argument(
                "同步目录禁止使用非本机盘符的设备/UNC 路径，必须位于本机磁盘",
            ));
        }
        return Ok(());
    }
    if slash_norm.starts_with(r"\\") {
        return Err(IpcError::invalid_argument(
            "同步目录禁止使用 UNC 网络共享路径，必须位于本机磁盘（由 Syncthing/NAS/iCloud 客户端负责本机同步）",
        ));
    }
    Ok(())
}

pub(crate) fn extract_windows_drive_root(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if raw.starts_with(r"\\?\")
        && bytes.len() >= 7
        && bytes[4].is_ascii_alphabetic()
        && bytes[5] == b':'
        && bytes[6] == b'\\'
    {
        return Some(format!("{}:\\", (bytes[4] as char).to_ascii_uppercase()));
    }
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
    }
    None
}

pub(crate) fn validate_drive_type(drive_type: u32, root: &str) -> Result<(), IpcError> {
    match drive_type {
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK => Ok(()),
        DRIVE_REMOTE => Err(IpcError::invalid_argument(format!(
            "同步目录必须位于本机磁盘，禁止使用远程网络映射盘 ({root})；请改用本机目录，由 Syncthing/NAS/iCloud 客户端负责本机同步"
        ))),
        DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR => Err(IpcError::invalid_argument(format!(
            "同步目录盘符不可用或非本机磁盘 ({root}, drive_type={drive_type})；同步目录必须位于本机磁盘，由 Syncthing/NAS/iCloud 客户端负责本机同步"
        ))),
        DRIVE_CDROM => Err(IpcError::invalid_argument(format!(
            "同步目录不支持只读光驱 ({root})；同步目录必须位于可写本机磁盘"
        ))),
        other => Err(IpcError::invalid_argument(format!(
            "同步目录盘符类型不受支持 ({root}, drive_type={other})；同步目录必须位于本机磁盘"
        ))),
    }
}

fn reject_nonlocal_sync_path(raw: &str, require_drive_root: bool) -> Result<(), IpcError> {
    reject_unc_or_device_prefix(raw)?;
    #[cfg(windows)]
    {
        if let Some(drive_root) = extract_windows_drive_root(raw) {
            let drive_type = win32_drive::query_drive_type(&drive_root);
            validate_drive_type(drive_type, &drive_root)?;
        } else if require_drive_root {
            return Err(IpcError::invalid_argument(
                "同步目录必须位于本机磁盘，禁止使用远程共享或非盘符绝对路径",
            ));
        }
    }
    #[cfg(not(windows))]
    let _ = require_drive_root;
    Ok(())
}

/// 逐级拒绝路径自身及其所有祖先中的符号链接 / junction / mount point。
pub(crate) fn reject_reparse_chain(path: &Path) -> Result<(), IpcError> {
    reject_nonlocal_sync_path(&path.to_string_lossy(), path.is_absolute())?;
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|err| {
            IpcError::invalid_argument(format!(
                "同步路径不可访问或不存在: {} ({err})",
                ancestor.display()
            ))
        })?;
        if metadata_is_reparse(ancestor, &metadata) {
            return Err(IpcError::invalid_argument(format!(
                "同步路径禁止经过符号链接/重解析点: {}",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .as_bytes()
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// `device_id` 同时用于文件名与 SQL 主键；必须是无分隔符的安全标识。
pub(crate) fn validate_device_id(device_id: &str) -> Result<(), IpcError> {
    let trimmed = device_id.trim();
    if trimmed != device_id || trimmed.is_empty() || trimmed.len() > 128 {
        return Err(IpcError::invalid_argument("device_id 非法或长度越界"));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(IpcError::invalid_argument(
            "device_id 严禁包含路径分隔符、`..` 或 NUL",
        ));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(IpcError::invalid_argument("device_id 不得为空"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(IpcError::invalid_argument(
            "device_id 必须以 ASCII 字母或数字开头",
        ));
    }
    if !bytes
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(IpcError::invalid_argument(
            "device_id 仅允许 ASCII 字母、数字、`.`、`_`、`-`",
        ));
    }
    Ok(())
}

/// 实体 / 边 ID 与既有仓储层保持同一白名单。
pub(crate) fn validate_entity_id(value: &str, label: &str) -> Result<(), IpcError> {
    let trimmed = value.trim();
    if trimmed != value || trimmed.is_empty() || trimmed.len() > 128 {
        return Err(IpcError::invalid_argument(format!("{label} 非法或长度越界")));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(IpcError::invalid_argument(format!("{label} 不得为空")));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(IpcError::invalid_argument(format!(
            "{label} 必须以 ASCII 字母或数字开头"
        )));
    }
    if !bytes.all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-')
    }) {
        return Err(IpcError::invalid_argument(format!(
            "{label} 含非法字符"
        )));
    }
    Ok(())
}

/// 同步目录内的普通文件名：单层、无 NUL、无 `..`、无路径分隔符。
pub(crate) fn validate_flat_file_name(file_name: &str) -> Result<(), IpcError> {    if file_name.is_empty()
        || file_name.len() > 255
        || file_name == "."
        || file_name == ".."
        || file_name.contains("..")
        || file_name.contains('\0')
        || file_name.contains('/')
        || file_name.contains('\\')
    {
        return Err(IpcError::invalid_argument(format!(
            "同步文件名非法: {file_name}"
        )));
    }
    Ok(())
}

/// 解析 `<device_id>_<seq:08>.avdelta`，任何第二位下划线或非 8 位序号都拒绝。
pub(crate) fn parse_delta_file_name(file_name: &str) -> Result<(String, u64), IpcError> {
    validate_flat_file_name(file_name)?;
    let stem = file_name
        .strip_suffix(".avdelta")
        .ok_or_else(|| IpcError::invalid_argument("不是 .avdelta 文件"))?;
    let (device_id, seq_text) = stem
        .rsplit_once('_')
        .ok_or_else(|| IpcError::invalid_argument("delta 文件名缺少序号"))?;
    if seq_text.len() != 8 || !seq_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(IpcError::invalid_argument(
            "delta 序号必须恰为 8 位十进制数字",
        ));
    }
    validate_device_id(device_id)?;
    let seq_no = seq_text
        .parse::<u64>()
        .map_err(|_| IpcError::invalid_argument("delta 序号解析失败"))?;
    Ok((device_id.to_string(), seq_no))
}

pub(crate) fn delta_file_name(device_id: &str, seq_no: u64) -> Result<String, IpcError> {
    validate_device_id(device_id)?;
    Ok(format!("{device_id}_{seq_no:08}.avdelta"))
}

pub(crate) fn parse_blob_file_name(file_name: &str) -> Result<String, IpcError> {
    validate_flat_file_name(file_name)?;
    let stem = file_name
        .strip_suffix(".avblob")
        .ok_or_else(|| IpcError::invalid_argument("不是 .avblob 文件"))?;
    if !is_lower_hex_64(stem) {
        return Err(IpcError::invalid_argument(
            ".avblob 文件名必须是密文的 64 位小写 SHA-256",
        ));
    }
    Ok(stem.to_string())
}

pub(crate) fn blob_file_name(ciphertext_sha256: &str) -> Result<String, IpcError> {
    if !is_lower_hex_64(ciphertext_sha256) {
        return Err(IpcError::invalid_argument(
            ".avblob 文件名摘要必须是 64 位小写 hex",
        ));
    }
    Ok(format!("{ciphertext_sha256}.avblob"))
}

/// 校验并规范化同步根目录；`create` 为真时按需创建 `peers/deltas/blobs`。
pub(crate) fn resolve_sync_root(
    raw: &str,
    data_dir: &Path,
    create: bool,
) -> Result<PathBuf, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("同步目录不得为空"));
    }
    if trimmed.contains('\0') {
        return Err(IpcError::invalid_argument("同步目录不得包含 NUL"));
    }
    reject_unc_or_device_prefix(trimmed)?;
    let candidate = Path::new(trimmed);
    if !candidate.is_absolute() {
        return Err(IpcError::invalid_argument("同步目录必须是绝对路径"));
    }
    reject_nonlocal_sync_path(trimmed, true)?;
    for component in candidate.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(IpcError::invalid_argument(
                "同步目录禁止包含 `.` 或 `..` 路径穿越片段",
            ));
        }
    }
    reject_reparse_chain(candidate)?;
    let metadata = fs::symlink_metadata(candidate)
        .map_err(|err| IpcError::invalid_argument(format!("同步目录不可访问: {err}")))?;
    if !metadata.is_dir() || metadata_is_reparse(candidate, &metadata) {
        return Err(IpcError::invalid_argument("同步目录必须是普通目录"));
    }
    let canonical = fs::canonicalize(candidate)
        .map_err(|err| IpcError::invalid_argument(format!("同步目录规范化失败: {err}")))?;
    reject_reparse_chain(&canonical)?;

    let data_canonical = fs::canonicalize(data_dir)
        .map_err(|err| IpcError::storage(format!("金库目录规范化失败: {err}")))?;
    if canonical == data_canonical || canonical.starts_with(&data_canonical) {
        return Err(IpcError::invalid_argument(
            "同步目录不得位于金库 data_dir 内部",
        ));
    }
    if data_canonical.starts_with(&canonical) {
        return Err(IpcError::invalid_argument(
            "同步目录不得包含金库 data_dir",
        ));
    }

    if create {
        for name in SYNC_DIRS {
            ensure_sync_subdir(&canonical, name)?;
        }
    }
    Ok(canonical)
}

pub(crate) fn ensure_sync_subdir(root: &Path, name: &str) -> Result<PathBuf, IpcError> {
    if !SYNC_DIRS.contains(&name) {
        return Err(IpcError::invalid_argument("未知同步子目录"));
    }
    reject_reparse_chain(root)?;
    let path = root.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata_is_reparse(&path, &metadata) || !metadata.is_dir() {
                return Err(IpcError::invalid_argument(format!(
                    "同步子目录被链接或非目录占用: {}",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&path)
                .map_err(|err| IpcError::storage(format!("创建同步子目录失败: {err}")))?;
            let metadata = fs::symlink_metadata(&path)
                .map_err(|err| IpcError::storage(format!("复核同步子目录失败: {err}")))?;
            if metadata_is_reparse(&path, &metadata) || !metadata.is_dir() {
                return Err(IpcError::invalid_argument("同步子目录复核失败"));
            }
        }
        Err(err) => {
            return Err(IpcError::storage(format!(
                "读取同步子目录失败: {err}"
            )))
        }
    }
    Ok(path)
}

pub(crate) fn read_file_checked(path: &Path, max_bytes: u64) -> Result<Vec<u8>, IpcError> {
    read_file_checked_in(legacy_sync_root(path)?, path, max_bytes)
}

pub(crate) fn write_file_atomic_checked(path: &Path, bytes: &[u8]) -> Result<(), IpcError> {
    write_file_atomic_checked_in(legacy_sync_root(path)?, path, bytes)
}

fn legacy_sync_root(path: &Path) -> Result<&Path, IpcError> {
    let parent = path
        .parent()
        .ok_or_else(|| IpcError::invalid_argument("同步文件缺少所属子目录"))?;
    let root = parent
        .parent()
        .ok_or_else(|| IpcError::invalid_argument("同步文件缺少同步根目录"))?;
    if !parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| SYNC_DIRS.contains(&name))
    {
        return Err(IpcError::invalid_argument("同步文件不在受控同步子目录内"));
    }
    Ok(root)
}

pub(crate) fn read_file_checked_in(
    canonical_root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, IpcError> {
    use std::io::Read;

    reject_reparse_chain(path)?;
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| IpcError::storage(format!("读取同步文件元信息失败: {err}")))?;
    if metadata_is_reparse(path, &metadata) || !metadata.is_file() {
        return Err(IpcError::invalid_argument(format!(
            "同步文件必须是普通文件: {}",
            path.display()
        )));
    }
    if metadata.len() > max_bytes {
        return Err(IpcError::invalid_argument(format!(
            "同步文件超过大小上限: {}",
            path.display()
        )));
    }
    let file = fs::File::open(path)
        .map_err(|err| IpcError::storage(format!("读取同步文件失败: {err}")))?;
    #[cfg(windows)]
    win32_handle::validate_open_handle(&file, canonical_root, path, false)?;
    #[cfg(not(windows))]
    let _ = canonical_root;
    let handle_metadata = file
        .metadata()
        .map_err(|err| IpcError::storage(format!("读取同步句柄元信息失败: {err}")))?;
    if !handle_metadata.is_file() {
        return Err(IpcError::invalid_argument(format!(
            "同步文件句柄必须是普通文件: {}",
            path.display()
        )));
    }
    if handle_metadata.len() > max_bytes {
        return Err(IpcError::invalid_argument(format!(
            "同步文件超过大小上限: {}",
            path.display()
        )));
    }
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|err| IpcError::storage(format!("读取同步文件失败: {err}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(IpcError::invalid_argument(format!(
            "同步文件超过大小上限: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(crate) fn write_file_atomic_checked_in(
    canonical_root: &Path,
    path: &Path,
    bytes: &[u8],
) -> Result<(), IpcError> {
    let parent = path
        .parent()
        .ok_or_else(|| IpcError::invalid_argument("同步文件缺少父目录"))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| IpcError::invalid_argument("同步文件名非 UTF-8"))?;
    validate_flat_file_name(file_name)?;
    reject_reparse_chain(parent)?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|err| IpcError::storage(format!("同步父目录不可访问: {err}")))?;
    if metadata_is_reparse(parent, &parent_meta) || !parent_meta.is_dir() {
        return Err(IpcError::invalid_argument("同步父目录必须是普通目录"));
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata_is_reparse(path, &metadata) || !metadata.is_file() {
            return Err(IpcError::invalid_argument(format!(
                "同步写入目标必须是普通文件: {}",
                path.display()
            )));
        }
    }
    write_file_replace(canonical_root, parent, file_name, bytes)
}

#[cfg(windows)]
fn write_file_replace(
    canonical_root: &Path,
    parent: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), IpcError> {
    use std::io::Write;

    let suffix = crypto::random_bytes::<8>()
        .map(|bytes| crypto::hex_encode(&bytes))
        .map_err(|err| IpcError::storage(format!("生成临时文件名失败: {err}")))?;
    let temp = parent.join(format!(".{file_name}.tmp-{suffix}"));
    let mut file = win32_handle::create_temp_file(&temp)
        .map_err(|err| IpcError::storage(format!("创建临时同步文件失败: {err}")))?;
    if let Err(err) = win32_handle::validate_open_handle(&file, canonical_root, &temp, false) {
        win32_handle::discard_open_file(&file);
        return Err(err);
    }
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        win32_handle::discard_open_file(&file);
        return Err(IpcError::storage(format!("写入同步文件失败: {err}")));
    }
    let parent_dir = match win32_handle::open_validated_directory(parent, canonical_root) {
        Ok(dir) => dir,
        Err(err) => {
            win32_handle::discard_open_file(&file);
            return Err(err);
        }
    };
    if let Err(err) = win32_handle::rename_open_file_over(&file, &parent_dir, file_name) {
        win32_handle::discard_open_file(&file);
        return Err(err);
    }
    drop(parent_dir);
    drop(file);
    Ok(())
}

#[cfg(not(windows))]
fn write_file_replace(
    _canonical_root: &Path,
    parent: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), IpcError> {
    let path = parent.join(file_name);
    let suffix = crypto::random_bytes::<8>()
        .map(|bytes| crypto::hex_encode(&bytes))
        .map_err(|err| IpcError::storage(format!("生成临时文件名失败: {err}")))?;
    let temp = parent.join(format!(".{file_name}.tmp-{suffix}"));
    {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .map_err(|err| IpcError::storage(format!("创建临时同步文件失败: {err}")))?;
        use std::io::Write;
        if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(IpcError::storage(format!("写入同步文件失败: {err}")));
        }
    }
    if path.exists() {
        if let Err(err) = fs::remove_file(&path) {
            let _ = fs::remove_file(&temp);
            return Err(IpcError::storage(format!("替换旧同步文件失败: {err}")));
        }
    }
    if let Err(err) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(IpcError::storage(format!("发布同步文件失败: {err}")));
    }
    Ok(())
}

/// 广度遍历 JSON 对象，收集所有 `cold_blob_id` / `blob_id` 引用。
pub(crate) fn collect_cold_blob_ids(value: &Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "cold_blob_id" || key == "blob_id" {
                    if let Some(id) = child.as_str() {
                        if is_lower_hex_64(id) {
                            out.insert(id.to_string());
                        }
                    }
                }
                collect_cold_blob_ids(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_cold_blob_ids(child, out);
            }
        }
        _ => {}
    }
}

/// 将对象/数组中的对象逐层展开为 `a.b.c -> 叶子值`，数组整体保留。
pub(crate) fn flatten_json_object(value: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    if let Value::Object(map) = value {
        for (key, child) in map {
            flatten_json_value(child, key, &mut out);
        }
    }
    out
}

fn flatten_json_value(value: &Value, path: &str, out: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, child) in map {
                flatten_json_value(child, &format!("{path}.{key}"), out);
            }
        }
        _ => {
            out.insert(path.to_string(), value.clone());
        }
    }
}

pub(crate) fn unflatten_json_fields(fields: &BTreeMap<String, Value>) -> Value {
    let mut root = Map::new();
    for (path, value) in fields {
        let parts: Vec<&str> = path.split('.').collect();
        insert_json_path(&mut root, &parts, value.clone());
    }
    Value::Object(root)
}

fn insert_json_path(map: &mut Map<String, Value>, parts: &[&str], value: Value) {
    if parts.is_empty() {
        return;
    }
    if parts.len() == 1 {
        map.insert(parts[0].to_string(), value);
        return;
    }
    let entry = map
        .entry(parts[0].to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Value::Object(child) = entry {
        insert_json_path(child, &parts[1..], value);
    }
}

pub(crate) fn mask_json_for_history(value: &Value) -> Option<String> {
    if value.is_null() {
        None
    } else {
        Some(value.to_string().chars().take(256).collect())
    }
}

pub(crate) fn status_is_archived(status: &str) -> bool {
    status == "archived"
}

pub(crate) fn generate_uuid_v4() -> Result<String, IpcError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| IpcError::storage(format!("安全随机源不可用: {err}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = crypto::hex_encode(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}
