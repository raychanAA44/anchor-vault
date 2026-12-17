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
    fs::read(path).map_err(|err| IpcError::storage(format!("读取同步文件失败: {err}")))
}

pub(crate) fn write_file_atomic_checked(path: &Path, bytes: &[u8]) -> Result<(), IpcError> {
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
        if let Err(err) = fs::remove_file(path) {
            let _ = fs::remove_file(&temp);
            return Err(IpcError::storage(format!("替换旧同步文件失败: {err}")));
        }
    }
    if let Err(err) = fs::rename(&temp, path) {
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
