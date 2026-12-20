//! Phase 2B · 白名单只读扫盘与 Win32 独占句柄两阶段粉碎。
//!
//! 安全不变量：
//! * Stage 1 扫描只读，绝不写入 `ColdStore`；只返回掩码预览与文件身份三元组。
//! * Stage 2 粉碎全程基于已持有句柄：逐级 `NtOpenFile(RootDirectory=...)`
//!   拒绝任何重解析点，最终文件 `ShareAccess = 0` 独占打开，校验
//!   volume serial / file index / 硬链接数 / NTFS ADS / 全文 SHA-256 后，
//!   三遍覆写并 `SetFileInformationByHandle(FileDispositionInfo)` 按句柄删除。
//! * 绝不调用路径式 `fs::remove_file` / `DeleteFileW` 删除目标文件。

use std::fs;
use std::path::{Component, Path};

use crate::core::crypto;
use crate::core::entities::{EntityType, ScanWhitelistRoot};
use crate::core::ssh_workshop;
use crate::ipc::{IpcError, ScanFindingKind};

pub const MAX_SCAN_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_SCAN_DEPTH: usize = 10;
const SCAN_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", ".venv"];

/// Anti-InfoStealer 硬拦截：禁止扫描或加入白名单的浏览器凭据与 Windows DPAPI/系统凭据库路径序列（大小写不敏感）。
/// 严禁使用裸单词 "vault" 或 "credentials"，避免误杀 ~/.aws/credentials 或用户正常 vault 目录。
const FORBIDDEN_PATH_SEQUENCES: &[&[&str]] = &[
    &["chrome", "user data"],
    &["edge", "user data"],
    &["bravesoftware"],
    &["firefox", "profiles"],
    &["opera software"],
    &["arc", "user data"],
    &["microsoft", "protect"],
    &["microsoft", "credentials"],
    &["microsoft", "vault"],
];

/// Anti-InfoStealer 硬拦截：禁止读取或入队的浏览器凭据文件名（大小写不敏感）。
const FORBIDDEN_CREDENTIAL_FILENAMES: &[&str] = &[
    "cookies",
    "login data",
    "web data",
    "local state",
    "key4.db",
    "logins.json",
];

/// 判断规范化路径是否命中浏览器凭据或 DPAPI 禁区（大小写不敏感）。
pub fn is_forbidden_browser_or_dpapi_path(raw_path: &str) -> bool {
    let normalized = raw_path.replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = normalized
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    for seq in FORBIDDEN_PATH_SEQUENCES {
        if segments.len() >= seq.len()
            && segments.windows(seq.len()).any(|win| win == *seq)
        {
            return true;
        }
    }
    if let Some(last) = segments.last() {
        if FORBIDDEN_CREDENTIAL_FILENAMES.contains(last) {
            return true;
        }
    }
    false
}

fn reject_browser_or_dpapi_path(path: &str) -> Result<(), IpcError> {
    if is_forbidden_browser_or_dpapi_path(path) {
        return Err(IpcError {
            code: crate::ipc::IpcErrorCode::Forbidden,
            message: format!("拒绝触碰浏览器凭据或 DPAPI 禁区路径: {path}"),
            detail: Some("ANTI_INFOSTEALER_BLOCKED".to_string()),
        });
    }
    Ok(())
}
const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "secret",
    "api_key",
    "apikey",
    "token",
    "password",
    "passwd",
    "private_key",
    "client_secret",
    "access_key",
    "credential",
    "authorization",
];

/// 扫描阶段识别出的文件内容类别；仅用于建议实体类型与后续合库。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialContent {
    OpenSshPrivateKey,
    PemPrivateKey,
    Env,
    StorageState,
    Json,
}

#[derive(Debug, Clone)]
pub struct DetectedCredential {
    pub kind: ScanFindingKind,
    pub suggested_entity_type: EntityType,
    pub masked_preview: String,
    pub key_names: Vec<String>,
    pub suggested_display_name: String,
    pub content: CredentialContent,
}

#[derive(Debug, Clone)]
pub struct ScannedCandidate {
    pub whitelist_root_id: String,
    pub canonical_path: String,
    pub relative_path: String,
    pub file_size: u64,
    pub file_sha256: String,
    pub volume_serial: u64,
    pub file_index_hi: u64,
    pub file_index_lo: u64,
    pub detected: DetectedCredential,
}

#[derive(Debug, Default)]
pub struct ScanOutput {
    pub scanned_roots: u32,
    pub scanned_files: u32,
    pub scanned_root_ids: Vec<String>,
    pub skipped_entries: Vec<String>,
    pub findings: Vec<ScannedCandidate>,
}

#[derive(Debug, Clone)]
pub struct VerifiedFile {
    pub bytes: Vec<u8>,
    pub file_size: u64,
    pub volume_serial: u64,
    pub file_index_hi: u64,
    pub file_index_lo: u64,
}

// ---------------------------------------------------------------------------
// 路径规范化与根目录安全校验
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

/// 统一成 SQLite / UI / Win32 都稳定的规范路径：去掉 `\\?\`，统一 `\`，
/// 去掉末尾分隔符（盘符根与 UNC 根在更早阶段即被拒绝）。
pub fn normalize_path_string(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("路径不得为空"));
    }
    if trimmed.contains('\0') {
        return Err(IpcError::invalid_argument("路径不得包含 NUL 字节"));
    }
    let clean = strip_verbatim_prefix(trimmed).replace('/', "\\");
    let trimmed_end = clean.trim_end_matches('\\');
    if trimmed_end.is_empty() {
        return Err(IpcError::invalid_argument("拒绝盘符根或 UNC 共享根"));
    }
    Ok(trimmed_end.to_string())
}

fn has_normal_component(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::Normal(_)))
}

fn path_is_within(path: &str, base: &str) -> bool {
    let path = path.trim_end_matches('\\').to_ascii_lowercase();
    let base = base.trim_end_matches('\\').to_ascii_lowercase();
    path == base || path.starts_with(&format!("{base}\\"))
}

fn system_dir_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for key in ["SystemRoot", "WINDIR"] {
        if let Ok(value) = std::env::var(key) {
            if let Ok(clean) = normalize_path_string(&value) {
                roots.push(clean);
            }
        }
    }
    for fallback in [
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
    ] {
        if let Ok(clean) = normalize_path_string(fallback) {
            roots.push(clean);
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

#[cfg(windows)]
fn metadata_is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn metadata_is_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// 拒绝路径链上任意一级重解析点（symlink / junction / mount point）。
fn reject_reparse_chain(clean: &str) -> Result<(), IpcError> {
    for ancestor in Path::new(clean).ancestors() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|err| {
            IpcError::invalid_argument(format!(
                "白名单目录不存在或不可访问: {} ({err})",
                ancestor.display()
            ))
        })?;
        if metadata_is_reparse(&metadata) {
            return Err(IpcError::invalid_argument(format!(
                "路径链包含重解析点，拒绝加入白名单: {}",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// 校验并返回可直接入库的规范目录路径。
pub fn validate_new_whitelist_root(raw: &str) -> Result<String, IpcError> {
    let normalized = normalize_path_string(raw)?;
    // 先检查用户输入路径本身：canonicalize 会跟随 symlink/junction，
    // 若不先拒绝，会把链接目标误当成合法白名单根。
    reject_reparse_chain(&normalized)?;
    let canonical = fs::canonicalize(&normalized).map_err(|err| {
        IpcError::invalid_argument(format!("白名单目录不存在或无法规范化: {err}"))
    })?;
    let clean = normalize_path_string(&canonical.to_string_lossy())?;

    if !has_normal_component(Path::new(&clean)) {
        return Err(IpcError::invalid_argument(
            "拒绝盘符根或 UNC 共享根作为白名单目录",
        ));
    }
    let metadata = fs::metadata(&clean)
        .map_err(|err| IpcError::invalid_argument(format!("白名单目录不可访问: {err}")))?;
    if !metadata.is_dir() {
        return Err(IpcError::invalid_argument("白名单路径必须是目录"));
    }
    for system in system_dir_roots() {
        if path_is_within(&clean, &system) {
            return Err(IpcError::invalid_argument(format!(
                "拒绝 Windows 系统目录或其子目录加入白名单: {clean}"
            )));
        }
    }
    reject_browser_or_dpapi_path(&normalized)?;
    reject_browser_or_dpapi_path(&clean)?;
    reject_reparse_chain(&clean)?;
    Ok(clean)
}

fn normal_relative_segments(
    root: &str,
    target: &str,
) -> Result<Vec<std::ffi::OsString>, IpcError> {
    let relative = Path::new(target).strip_prefix(Path::new(root)).map_err(|_| {
        IpcError::validation_failed("目标文件不在白名单根目录内")
    })?;
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(value) => segments.push(value.to_os_string()),
            _ => {
                return Err(IpcError::validation_failed(
                    "目标路径包含非普通路径段（拒绝 .. / 根 / 前缀）",
                ))
            }
        }
    }
    if segments.is_empty() {
        return Err(IpcError::validation_failed("目标路径不得指向白名单根目录本身"));
    }
    Ok(segments)
}

// ---------------------------------------------------------------------------
// 内容识别（绝不回显原文）
// ---------------------------------------------------------------------------

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

fn value_is_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("${")
        || lower.starts_with('<')
        || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower == "changeme"
        || lower == "change_me"
        || lower == "example"
        || lower == "placeholder"
        || lower.starts_with("xxxx")
        || lower.starts_with("****")
        || trimmed.starts_with("••")
}

fn parse_env_entries(text: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_start_matches("export ").trim();
        if key.is_empty() || key.chars().count() > 128 {
            continue;
        }
        let value = value.trim().trim_matches('"').trim_matches('\'');
        entries.push((key.to_string(), value.to_string()));
    }
    entries
}

fn collect_json_key_names(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if is_sensitive_key_name(key) || matches!(key.as_str(), "type" | "client_email" | "project_id") {
                    if !out.iter().any(|existing| existing == key) {
                        out.push(key.clone());
                    }
                }
                collect_json_key_names(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_key_names(item, out);
            }
        }
        _ => {}
    }
}

fn json_looks_like_credentials(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            if map
                .get("type")
                .and_then(|item| item.as_str())
                .is_some_and(|kind| kind == "service_account")
            {
                return true;
            }
            if map.contains_key("mcpServers") || map.contains_key("private_key") {
                return true;
            }
            map.iter().any(|(key, child)| {
                is_sensitive_key_name(key)
                    || matches!(child, serde_json::Value::Object(_) | serde_json::Value::Array(_))
                        && json_looks_like_credentials(child)
            })
        }
        serde_json::Value::Array(items) => items.iter().any(json_looks_like_credentials),
        _ => false,
    }
}

fn display_name_for(path: &Path, fallback: &str) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .filter(|stem| !stem.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

pub fn detect_credential(path: &Path, bytes: &[u8]) -> Option<DetectedCredential> {
    if ssh_workshop::is_openssh_private_key(bytes) {
        return Some(DetectedCredential {
            kind: ScanFindingKind::SshPrivateKey,
            suggested_entity_type: EntityType::SshKey,
            masked_preview: "OpenSSH 私钥（原文仅封入加密冷块）".to_string(),
            key_names: vec!["OPENSSH PRIVATE KEY".to_string()],
            suggested_display_name: display_name_for(path, "OpenSSH Key"),
            content: CredentialContent::OpenSshPrivateKey,
        });
    }

    let text = String::from_utf8_lossy(bytes);
    let pem_markers = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
    ];
    if pem_markers.iter().any(|marker| text.contains(marker)) {
        return Some(DetectedCredential {
            kind: ScanFindingKind::PemKey,
            suggested_entity_type: EntityType::CloudAccount,
            masked_preview: "PEM 私钥（原文仅封入加密冷块）".to_string(),
            key_names: vec!["PEM PRIVATE KEY".to_string()],
            suggested_display_name: display_name_for(path, "PEM Key"),
            content: CredentialContent::PemPrivateKey,
        });
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if value
            .get("cookies")
            .is_some_and(serde_json::Value::is_array)
        {
            let cookie_count = value
                .get("cookies")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let origin_count = value
                .get("origins")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            return Some(DetectedCredential {
                kind: ScanFindingKind::StorageState,
                suggested_entity_type: EntityType::BrowserContainer,
                masked_preview: format!(
                    "Playwright storageState：cookies={cookie_count}, origins={origin_count}"
                ),
                key_names: vec!["cookies".to_string(), "origins".to_string()],
                suggested_display_name: display_name_for(path, "Playwright Container"),
                content: CredentialContent::StorageState,
            });
        }
        if json_looks_like_credentials(&value) {
            let mut key_names = Vec::new();
            collect_json_key_names(&value, &mut key_names);
            key_names.sort();
            key_names.truncate(32);
            let display_name = value
                .get("client_email")
                .and_then(serde_json::Value::as_str)
                .filter(|email| !email.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| display_name_for(path, "JSON Credential"));
            return Some(DetectedCredential {
                kind: ScanFindingKind::JsonCredential,
                suggested_entity_type: EntityType::CloudAccount,
                masked_preview: format!("JSON 凭据：{}", key_names.join(", ")),
                key_names,
                suggested_display_name: display_name,
                content: CredentialContent::Json,
            });
        }
    }

    let entries = parse_env_entries(&text);
    let mut secret_keys = Vec::new();
    for (key, value) in &entries {
        if is_sensitive_key_name(key) && !value_is_placeholder(value) {
            secret_keys.push(key.clone());
        }
    }
    secret_keys.sort();
    secret_keys.dedup();
    if !secret_keys.is_empty() {
        return Some(DetectedCredential {
            kind: ScanFindingKind::EnvSecret,
            suggested_entity_type: EntityType::CloudAccount,
            masked_preview: format!(".env 敏感键：{}", secret_keys.join(", ")),
            key_names: secret_keys,
            suggested_display_name: display_name_for(path, ".env Secrets"),
            content: CredentialContent::Env,
        });
    }

    None
}

// ---------------------------------------------------------------------------
// Stage 1：只读遍历
// ---------------------------------------------------------------------------

fn scan_directory(
    root: &str,
    current: &Path,
    depth: usize,
    root_id: &str,
    output: &mut ScanOutput,
) -> Result<(), IpcError> {
    if depth > MAX_SCAN_DEPTH {
        output.skipped_entries.push(format!(
            "深度超过 {MAX_SCAN_DEPTH}: {}",
            current.display()
        ));
        return Ok(());
    }
    if depth == 0 {
        verify_directory_no_reparse(root)?;
    }
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(current)
        .map_err(|err| IpcError::storage(format!("读取白名单目录失败: {err}")))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) => {
                output
                    .skipped_entries
                    .push(format!("不可访问: {} ({err})", path.display()));
                continue;
            }
        };
        if metadata_is_reparse(&metadata) {
            output
                .skipped_entries
                .push(format!("重解析点: {}", path.display()));
            continue;
        }
        let clean = match path.to_str() {
            Some(value) => match normalize_path_string(value) {
                Ok(value) => value,
                Err(_) => {
                    output
                        .skipped_entries
                        .push(format!("路径无法规范化: {}", path.display()));
                    continue;
                }
            },
            None => {
                output
                    .skipped_entries
                    .push(format!("非 UTF-8 路径: {}", path.display()));
                continue;
            }
        };
        if !path_is_within(&clean, root) {
            output
                .skipped_entries
                .push(format!("越界路径: {}", path.display()));
            continue;
        }
        if is_forbidden_browser_or_dpapi_path(&clean) {
            output
                .skipped_entries
                .push(format!("反窃密禁区已拦截: {}", path.display()));
            continue;
        }

        if metadata.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if SCAN_SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            if depth + 1 > MAX_SCAN_DEPTH {
                output
                    .skipped_entries
                    .push(format!("深度超过 {MAX_SCAN_DEPTH}: {}", path.display()));
                continue;
            }
            if let Err(err) = verify_directory_no_reparse(&clean) {
                output
                    .skipped_entries
                    .push(format!("目录校验失败: {} ({err})", path.display()));
                continue;
            }
            scan_directory(root, &path, depth + 1, root_id, output)?;
        } else if metadata.is_file() {
            if metadata.len() > MAX_SCAN_FILE_BYTES {
                output.skipped_entries.push(format!(
                    "文件超过 {} 字节: {}",
                    MAX_SCAN_FILE_BYTES,
                    path.display()
                ));
                continue;
            }
            let verified = match read_file_within_root(root, &clean, MAX_SCAN_FILE_BYTES) {
                Ok(verified) => verified,
                Err(err) => {
                    output
                        .skipped_entries
                        .push(format!("读取/校验失败: {} ({err})", path.display()));
                    continue;
                }
            };
            output.scanned_files = output.scanned_files.saturating_add(1);
            let Some(detected) = detect_credential(&path, &verified.bytes) else {
                continue;
            };
            let relative = Path::new(&clean)
                .strip_prefix(Path::new(root))
                .map(|value| value.to_string_lossy().to_string())
                .unwrap_or_else(|_| clean.clone());
            output.findings.push(ScannedCandidate {
                whitelist_root_id: root_id.to_string(),
                canonical_path: clean,
                relative_path: relative,
                file_size: verified.file_size,
                file_sha256: crypto::sha256_hex(&verified.bytes),
                volume_serial: verified.volume_serial,
                file_index_hi: verified.file_index_hi,
                file_index_lo: verified.file_index_lo,
                detected,
            });
        }
    }
    Ok(())
}

/// 遍历启用白名单根；`root_ids` 非空时仅扫描指定根。Stage 1 绝不写冷块。
pub fn scan_roots(
    roots: &[ScanWhitelistRoot],
    root_ids: &[String],
) -> Result<ScanOutput, IpcError> {
    let mut output = ScanOutput::default();
    for root in roots {
        if !root.enabled {
            continue;
        }
        if !root_ids.is_empty() && !root_ids.iter().any(|id| id == &root.id) {
            continue;
        }
        let root_path = normalize_path_string(&root.canonical_path)?;
        if !has_normal_component(Path::new(&root_path)) {
            return Err(IpcError::validation_failed(format!(
                "白名单根不是合法目录: {root_path}"
            )));
        }
        output.scanned_roots = output.scanned_roots.saturating_add(1);
        output.scanned_root_ids.push(root.id.clone());
        scan_directory(&root_path, Path::new(&root_path), 0, &root.id, &mut output)?;
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Stage 2 磁盘执行
// ---------------------------------------------------------------------------

/// 校验文件仍在白名单根内，并返回独占/共享句柄层的只读结果。
pub fn read_file_within_root(
    root_path: &str,
    canonical_path: &str,
    max_size: u64,
) -> Result<VerifiedFile, IpcError> {
    let root = normalize_path_string(root_path)?;
    let target = normalize_path_string(canonical_path)?;
    if !path_is_within(&target, &root) {
        return Err(IpcError::validation_failed("目标文件不在白名单根目录内"));
    }
    let segments = normal_relative_segments(&root, &target)?;
    let (file_name, dirs) = segments
        .split_last()
        .ok_or_else(|| IpcError::validation_failed("目标路径不得为空"))?;

    #[cfg(windows)]
    {
        let mut parent = win32::open_root_dir(&root)?;
        for dir in dirs {
            let child = win32::open_relative_dir(&parent, dir.as_os_str())?;
            parent = child;
        }
        let file = win32::open_relative_file_shared(&parent, file_name.as_os_str())?;
        let info = win32::file_info(&file)?;
        if info.is_reparse() || info.is_directory() {
            return Err(IpcError::conflict("目标文件已被替换为目录或重解析点"));
        }
        if info.size > max_size {
            return Err(IpcError::validation_failed(format!(
                "目标文件超过 {max_size} 字节上限"
            )));
        }
        if info.number_of_links > 1 {
            // 扫描允许记录，但后续粉碎会拒绝；此处保留身份供用户决策。
        }
        let bytes = win32::read_all(&file, info.size)?;
        if bytes.len() as u64 != info.size {
            return Err(IpcError::conflict("目标文件读取长度与句柄元数据不一致"));
        }
        Ok(VerifiedFile {
            bytes,
            file_size: info.size,
            volume_serial: info.volume_serial,
            file_index_hi: info.index_hi,
            file_index_lo: info.index_lo,
        })
    }

    #[cfg(not(windows))]
    {
        let _ = (dirs, file_name);
        let metadata = fs::metadata(&target)
            .map_err(|err| IpcError::conflict(format!("目标文件不可访问: {err}")))?;
        if !metadata.is_file() {
            return Err(IpcError::conflict("目标不是普通文件"));
        }
        if metadata.len() > max_size {
            return Err(IpcError::validation_failed(format!(
                "目标文件超过 {max_size} 字节上限"
            )));
        }
        let bytes = fs::read(&target)
            .map_err(|err| IpcError::conflict(format!("目标文件读取失败: {err}")))?;
        Ok(VerifiedFile {
            bytes,
            file_size: metadata.len(),
            volume_serial: 0,
            file_index_hi: 0,
            file_index_lo: 0,
        })
    }
}

fn verify_directory_no_reparse(clean: &str) -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        let handle = win32::open_root_dir(clean)?;
        let info = win32::file_info(&handle)?;
        if info.is_reparse() || !info.is_directory() {
            return Err(IpcError::conflict("目录已被替换为重解析点或普通文件"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let metadata = fs::symlink_metadata(clean)
            .map_err(|err| IpcError::conflict(format!("目录不可访问: {err}")))?;
        if metadata_is_reparse(&metadata) || !metadata.is_dir() {
            return Err(IpcError::conflict("目录已被替换为重解析点或普通文件"));
        }
        Ok(())
    }
}

/// 在已原子领取 `shredding` 回执后执行磁盘粉碎；失败由调用方落 `shred_failed`。
pub fn execute_shred(
    receipt: &crate::core::entities::ShredReceipt,
    whitelist_root_path: &str,
) -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        let root = normalize_path_string(whitelist_root_path)?;
        let target = normalize_path_string(&receipt.canonical_path)?;
        if !path_is_within(&target, &root) {
            return Err(IpcError::conflict("回执路径已不在白名单根目录内"));
        }
        let segments = normal_relative_segments(&root, &target)?;
        let (file_name, dirs) = segments
            .split_last()
            .ok_or_else(|| IpcError::conflict("回执目标路径为空"))?;

        // 全程持有白名单根与各级中间目录句柄：不授予 FILE_SHARE_DELETE，
        // 祖先/父目录在粉碎完成前无法被重命名或删除，封死路径替换 TOCTOU。
        let mut held_dirs: Vec<win32::OwnedHandle> = Vec::new();
        held_dirs.push(win32::open_root_dir(&root)?);
        for dir in dirs {
            let parent = held_dirs
                .last()
                .ok_or_else(|| IpcError::conflict("目录句柄链意外为空"))?;
            let child = win32::open_relative_dir(parent, dir.as_os_str())?;
            held_dirs.push(child);
        }
        let parent = held_dirs
            .last()
            .ok_or_else(|| IpcError::conflict("目录句柄链意外为空"))?;
        let file = win32::open_relative_file_exclusive(parent, file_name.as_os_str())?;
        let info = win32::file_info(&file)?;
        if info.is_reparse() {
            return Err(IpcError::conflict("拒绝粉碎重解析点"));
        }
        if info.is_directory() {
            return Err(IpcError::conflict("拒绝粉碎目录"));
        }
        if info.number_of_links > 1 {
            return Err(IpcError::conflict(
                "目标文件存在多个硬链接，拒绝覆写以免破坏其他引用",
            ));
        }
        if info.volume_serial != receipt.volume_serial
            || info.index_hi != receipt.file_index_hi
            || info.index_lo != receipt.file_index_lo
        {
            return Err(IpcError::conflict(
                "目标文件身份三元组与回执不一致，已拒绝粉碎",
            ));
        }
        if info.size > MAX_SCAN_FILE_BYTES {
            return Err(IpcError::conflict("目标文件超过 1 MiB 扫描上限，已拒绝粉碎"));
        }
        win32::reject_alternate_data_streams(&file)?;

        let bytes = win32::read_all(&file, info.size)?;
        if bytes.len() as u64 != info.size {
            return Err(IpcError::conflict("目标文件读取长度不一致"));
        }
        if crypto::sha256_hex(&bytes) != receipt.file_sha256 {
            return Err(IpcError::conflict(
                "目标文件内容 SHA-256 与回执不一致，已拒绝粉碎",
            ));
        }
        win32::three_pass_overwrite_and_delete_by_handle(&file, info.size)?;
        // 文件句柄按句柄删除完成后才释放祖先目录锁，避免删除窗口内父路径被换走。
        drop(file);
        drop(held_dirs);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (receipt, whitelist_root_path);
        Err(IpcError::storage(
            "Win32 独占句柄防 TOCTOU 粉碎仅支持 Windows NTFS",
        ))
    }
}

pub fn shred_disclosure() -> String {
    "SSD 磨损均衡、系统卷影副本与 Git 历史无法通过文件覆写彻底抹除；但凭据原文已完整封入加密冷块，可在库内继续恢复。".to_string()
}

// ---------------------------------------------------------------------------
// Win32 FFI（仅 Windows 编译）
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win32 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use super::IpcError;

    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_TRAVERSE: u32 = 0x0000_0020;

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    const FILE_BEGIN: u32 = 0;
    const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
    const FILE_STREAM_INFORMATION_CLASS: u32 = 22;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        number_of_links: u32,
        index_high: u32,
        index_low: u32,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status: i32,
        information: usize,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Handle,
        object_name: *mut UnicodeString,
        attributes: u32,
        security_descriptor: *mut core::ffi::c_void,
        security_quality_of_service: *mut core::ffi::c_void,
    }

    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }

    #[repr(C)]
    struct FileStreamInformationHeader {
        next_entry_offset: u32,
        stream_name_length: u32,
        stream_size: i64,
        stream_allocation_size: i64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const core::ffi::c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn GetFileInformationByHandle(
            handle: Handle,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn ReadFile(
            handle: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn WriteFile(
            handle: Handle,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn SetFilePointerEx(
            handle: Handle,
            distance: i64,
            new_position: *mut i64,
            move_method: u32,
        ) -> i32;
        fn FlushFileBuffers(handle: Handle) -> i32;
        fn SetFileInformationByHandle(
            handle: Handle,
            information_class: u32,
            information: *const core::ffi::c_void,
            buffer_size: u32,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtOpenFile(
            file_handle: *mut Handle,
            desired_access: u32,
            object_attributes: *mut ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            share_access: u32,
            open_options: u32,
        ) -> i32;
        fn NtQueryInformationFile(
            file_handle: Handle,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut u8,
            length: u32,
            file_information_class: u32,
        ) -> i32;
    }

    pub struct OwnedHandle(Handle);

    impl OwnedHandle {
        fn new(handle: Handle) -> Result<Self, IpcError> {
            if handle == INVALID_HANDLE_VALUE || handle == 0 {
                Err(IpcError::storage(format!(
                    "Win32 句柄打开失败: {}",
                    std::io::Error::last_os_error()
                )))
            } else {
                Ok(Self(handle))
            }
        }

        pub fn raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && self.0 != 0 {
                unsafe {
                    let _ = CloseHandle(self.0 as *mut core::ffi::c_void);
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct FileInfo {
        pub attributes: u32,
        pub volume_serial: u64,
        pub size: u64,
        pub number_of_links: u32,
        pub index_hi: u64,
        pub index_lo: u64,
    }

    impl FileInfo {
        pub fn is_reparse(self) -> bool {
            self.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        }

        pub fn is_directory(self) -> bool {
            self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        }
    }

    fn wide_units(value: &OsStr) -> Vec<u16> {
        let mut units: Vec<u16> = value.encode_wide().collect();
        units.push(0);
        units
    }

    fn wide_path(path: &str) -> Vec<u16> {
        wide_units(OsStr::new(path))
    }

    fn last_error(context: &str) -> IpcError {
        IpcError::storage(format!("{context}: {}", std::io::Error::last_os_error()))
    }

    pub fn open_root_dir(path: &str) -> Result<OwnedHandle, IpcError> {
        let path = wide_path(path);
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                0,
            )
        };
        let owned = OwnedHandle::new(handle)?;
        let info = file_info(&owned)?;
        if info.is_reparse() || !info.is_directory() {
            return Err(IpcError::conflict("白名单根是重解析点或不是目录"));
        }
        Ok(owned)
    }

    fn nt_open_relative(
        parent: &OwnedHandle,
        name: &OsStr,
        desired_access: u32,
        share_access: u32,
        open_options: u32,
    ) -> Result<OwnedHandle, IpcError> {
        let mut name_buffer = wide_units(name);
        let name_units = name_buffer.len().saturating_sub(1);
        let mut unicode = UnicodeString {
            length: (name_units * 2) as u16,
            maximum_length: (name_buffer.len() * 2) as u16,
            buffer: name_buffer.as_mut_ptr(),
        };
        let mut attributes = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: parent.raw(),
            object_name: &mut unicode,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: core::ptr::null_mut(),
            security_quality_of_service: core::ptr::null_mut(),
        };
        let mut io = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut handle: Handle = 0;
        let status = unsafe {
            NtOpenFile(
                &mut handle,
                desired_access,
                &mut attributes,
                &mut io,
                share_access,
                open_options,
            )
        };
        if status < 0 {
            return Err(IpcError::conflict(format!(
                "NT 相对句柄打开失败（status=0x{:08X}）",
                status as u32
            )));
        }
        OwnedHandle::new(handle)
    }

    pub fn open_relative_dir(parent: &OwnedHandle, name: &OsStr) -> Result<OwnedHandle, IpcError> {
        let owned = nt_open_relative(
            parent,
            name,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )?;
        let info = file_info(&owned)?;
        if info.is_reparse() || !info.is_directory() {
            return Err(IpcError::conflict("中间目录是重解析点或不是目录"));
        }
        Ok(owned)
    }

    pub fn open_relative_file_shared(
        parent: &OwnedHandle,
        name: &OsStr,
    ) -> Result<OwnedHandle, IpcError> {
        let owned = nt_open_relative(
            parent,
            name,
            GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )?;
        let info = file_info(&owned)?;
        if info.is_reparse() || info.is_directory() {
            return Err(IpcError::conflict("目标文件是重解析点或不是普通文件"));
        }
        Ok(owned)
    }

    pub fn open_relative_file_exclusive(
        parent: &OwnedHandle,
        name: &OsStr,
    ) -> Result<OwnedHandle, IpcError> {
        // ShareAccess = 0：从打开到按句柄删除期间禁止任何其他读写/重命名/删除。
        nt_open_relative(
            parent,
            name,
            GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
            0,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    }

    pub fn file_info(handle: &OwnedHandle) -> Result<FileInfo, IpcError> {
        let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut info) };
        if ok == 0 {
            return Err(last_error("GetFileInformationByHandle 失败"));
        }
        Ok(FileInfo {
            attributes: info.attributes,
            volume_serial: info.volume_serial as u64,
            size: ((info.size_high as u64) << 32) | info.size_low as u64,
            number_of_links: info.number_of_links,
            index_hi: info.index_high as u64,
            index_lo: info.index_low as u64,
        })
    }

    pub fn read_all(handle: &OwnedHandle, expected_size: u64) -> Result<Vec<u8>, IpcError> {
        let mut position = 0i64;
        if unsafe { SetFilePointerEx(handle.raw(), 0, &mut position, FILE_BEGIN) } == 0 {
            return Err(last_error("SetFilePointerEx 失败"));
        }
        let mut output = Vec::with_capacity(expected_size as usize);
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle.raw(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    &mut read,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("ReadFile 失败"));
            }
            if read == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..read as usize]);
            if output.len() as u64 > expected_size {
                return Err(IpcError::conflict("文件在读取过程中增长，已拒绝"));
            }
        }
        Ok(output)
    }

    pub fn reject_alternate_data_streams(handle: &OwnedHandle) -> Result<(), IpcError> {
        let mut buffer = vec![0u8; 64 * 1024];
        let mut io = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            NtQueryInformationFile(
                handle.raw(),
                &mut io,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                FILE_STREAM_INFORMATION_CLASS,
            )
        };
        if status == STATUS_BUFFER_OVERFLOW {
            // 流数量异常多：直接 fail closed。
            return Err(IpcError::conflict(
                "NTFS 备用数据流列表超过安全缓冲上限，已拒绝粉碎",
            ));
        }
        if status < 0 {
            return Err(IpcError::conflict(format!(
                "无法枚举 NTFS 备用数据流（status=0x{:08X}），已拒绝粉碎",
                status as u32
            )));
        }
        let header_len = std::mem::size_of::<FileStreamInformationHeader>();
        let information = io.information.min(buffer.len());
        let mut offset = 0usize;
        loop {
            if offset + header_len > information {
                return Err(IpcError::conflict("NTFS 流信息结构损坏，已拒绝粉碎"));
            }
            let header =
                unsafe { &*(buffer[offset..].as_ptr() as *const FileStreamInformationHeader) };
            let name_len = header.stream_name_length as usize;
            if name_len % 2 != 0 || offset + header_len + name_len > information {
                return Err(IpcError::conflict("NTFS 流名称长度损坏，已拒绝粉碎"));
            }
            let name_start = offset + header_len;
            let name_units: Vec<u16> = buffer[name_start..name_start + name_len]
                .chunks_exact(2)
                .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
                .collect();
            let name = String::from_utf16_lossy(&name_units);
            if !name.eq_ignore_ascii_case("::$DATA") {
                return Err(IpcError::conflict(format!(
                    "目标文件存在 NTFS 备用数据流 {name}，已拒绝粉碎"
                )));
            }
            if header.next_entry_offset == 0 {
                break;
            }
            offset = offset
                .checked_add(header.next_entry_offset as usize)
                .ok_or_else(|| IpcError::conflict("NTFS 流信息偏移溢出"))?;
        }
        Ok(())
    }

    pub fn three_pass_overwrite_and_delete_by_handle(
        handle: &OwnedHandle,
        size: u64,
    ) -> Result<(), IpcError> {
        let mut buffer = vec![0u8; 64 * 1024];
        for pass in 0..3u8 {
            let mut position = 0i64;
            if unsafe { SetFilePointerEx(handle.raw(), 0, &mut position, FILE_BEGIN) } == 0 {
                return Err(last_error("覆写前 SetFilePointerEx 失败"));
            }
            let mut offset = 0u64;
            while offset < size {
                let chunk = (size - offset).min(buffer.len() as u64) as usize;
                if pass == 1 {
                    getrandom::getrandom(&mut buffer[..chunk])
                        .map_err(|err| IpcError::storage(format!("CSPRNG 不可用: {err}")))?;
                } else {
                    buffer[..chunk].fill(0);
                }
                let mut written = 0u32;
                let ok = unsafe {
                    WriteFile(
                        handle.raw(),
                        buffer.as_ptr(),
                        chunk as u32,
                        &mut written,
                        core::ptr::null_mut(),
                    )
                };
                if ok == 0 || written as usize != chunk {
                    return Err(last_error("覆写 WriteFile 失败"));
                }
                offset += chunk as u64;
            }
            if unsafe { FlushFileBuffers(handle.raw()) } == 0 {
                return Err(last_error("FlushFileBuffers 失败"));
            }
        }

        let disposition = FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle.raw(),
                FILE_DISPOSITION_INFO_CLASS,
                &disposition as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error("按句柄删除 SetFileInformationByHandle 失败"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{ShredReceipt, ShredReceiptStatus};
    use crate::core::storage::cold::ColdStore;

    struct Fixture {
        dir: std::path::PathBuf,
        root: std::path::PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-shred-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let root = dir.join("root");
            std::fs::create_dir_all(&root).unwrap();
            Self { dir, root }
        }

        fn root_string(&self) -> String {
            normalize_path_string(&self.root.to_string_lossy()).unwrap()
        }

        fn write(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
            let path = self.root.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, bytes).unwrap();
            path
        }

        fn receipt(&self, path: &std::path::Path, bytes: &[u8]) -> ShredReceipt {
            let clean = normalize_path_string(&path.to_string_lossy()).unwrap();
            let verified =
                read_file_within_root(&self.root_string(), &clean, MAX_SCAN_FILE_BYTES).unwrap();
            assert_eq!(verified.bytes.as_slice(), bytes);
            ShredReceipt {
                id: "shred_test".to_string(),
                whitelist_root_id: "scanroot_test".to_string(),
                canonical_path: clean,
                volume_serial: verified.volume_serial,
                file_index_hi: verified.file_index_hi,
                file_index_lo: verified.file_index_lo,
                file_sha256: crypto::sha256_hex(bytes),
                entity_id: "ent_test".to_string(),
                cold_blob_id: crypto::sha256_hex(bytes),
                status: ShredReceiptStatus::Ready,
                created_at: 1,
                updated_at: 1,
                shredded_at: None,
                error_message: None,
                recoverable_valid: true,
                invalid_reason: None,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn scan_root(fixture: &Fixture) -> ScanWhitelistRoot {
        ScanWhitelistRoot {
            id: "scanroot_test".to_string(),
            canonical_path: fixture.root_string(),
            label: None,
            enabled: true,
            last_scanned_at: None,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn stage_one_scan_is_read_only_and_writes_zero_cold_blobs() {
        let fixture = Fixture::new("scan");
        fixture.write(
            ".env",
            b"API_KEY=real-secret-value\nTOKEN=another-real-token\n",
        );
        let cold_dir = fixture.dir.join("cold");
        let cold = ColdStore::new(&fixture.dir, [7u8; 32]).unwrap();
        assert_eq!(std::fs::read_dir(&cold_dir).unwrap().count(), 0);

        let output = scan_roots(&[scan_root(&fixture)], &[]).unwrap();
        assert_eq!(output.scanned_roots, 1);
        assert!(output
            .findings
            .iter()
            .any(|item| item.detected.kind == ScanFindingKind::EnvSecret));
        assert_eq!(
            std::fs::read_dir(&cold_dir).unwrap().count(),
            0,
            "Stage 1 扫描必须 0 冷块写入"
        );
        let _ = &cold;
    }

    #[test]
    fn root_validation_rejects_drive_roots_system_dirs_and_reparse_chain() {
        assert!(validate_new_whitelist_root(r"C:\").is_err());
        if std::path::Path::new(r"C:\Windows").exists() {
            assert!(validate_new_whitelist_root(r"C:\Windows").is_err());
            assert!(validate_new_whitelist_root(r"C:\Windows\System32").is_err());
        }
        let fixture = Fixture::new("roots");
        let accepted = validate_new_whitelist_root(&fixture.root_string()).unwrap();
        assert!(!accepted.starts_with(r"\\?\"));

        #[cfg(windows)]
        {
            let link = fixture.dir.join("link");
            if std::os::windows::fs::symlink_dir(&fixture.root, &link).is_ok() {
                assert!(validate_new_whitelist_root(&link.to_string_lossy()).is_err());
            }
        }
    }

    #[test]
    fn hardlinks_are_refused_and_file_remains_intact() {
        let fixture = Fixture::new("hardlink");
        let bytes = b"API_KEY=real-secret-value\n";
        let file = fixture.write("secret.env", bytes);
        let link = fixture.dir.join("secret.link");
        std::fs::hard_link(&file, &link).unwrap();
        let receipt = fixture.receipt(&file, bytes);
        let error = execute_shred(&receipt, &fixture.root_string()).unwrap_err();
        assert!(error.message.contains("硬链接"));
        assert!(file.exists());
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        assert_eq!(std::fs::read(&link).unwrap(), bytes);
    }

    #[test]
    fn ntfs_alternate_data_streams_are_refused_and_file_remains_intact() {
        let fixture = Fixture::new("ads");
        let bytes = b"TOKEN=real-secret-value\n";
        let file = fixture.write("secret.env", bytes);
        let ads_path = format!("{}:secret", file.display());
        std::fs::write(&ads_path, b"hidden").unwrap();
        let receipt = fixture.receipt(&file, bytes);
        let error = execute_shred(&receipt, &fixture.root_string()).unwrap_err();
        assert!(error.message.contains("备用数据流"));
        assert!(file.exists());
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        assert_eq!(std::fs::read(&ads_path).unwrap(), b"hidden");
    }

    #[test]
    fn tampered_content_is_refused_and_file_remains_intact() {
        let fixture = Fixture::new("tamper");
        let bytes = b"PASSWORD=real-secret-value\n";
        let file = fixture.write("secret.env", bytes);
        let receipt = fixture.receipt(&file, bytes);
        std::fs::write(&file, b"PASSWORD=tampered\n").unwrap();
        let error = execute_shred(&receipt, &fixture.root_string()).unwrap_err();
        assert!(error.message.contains("SHA-256"));
        assert!(file.exists());
        assert_eq!(std::fs::read(&file).unwrap(), b"PASSWORD=tampered\n");
    }

    #[cfg(windows)]
    #[test]
    fn symlink_target_is_refused_and_remains_intact() {
        let fixture = Fixture::new("symlink");
        let bytes = b"PRIVATE_KEY=real-secret-value\n";
        let target = fixture.write("target.env", bytes);
        let link = fixture.root.join("link.env");
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            return;
        }
        let mut receipt = fixture.receipt(&target, bytes);
        receipt.canonical_path =
            normalize_path_string(&link.to_string_lossy()).unwrap();
        let error = execute_shred(&receipt, &fixture.root_string()).unwrap_err();
        assert!(error.message.contains("重解析点"));
        assert!(target.exists());
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
    }

    #[cfg(windows)]
    #[test]
    fn held_directory_handles_block_ancestor_and_parent_rename() {
        let fixture = Fixture::new("dir-lock");
        let parent = fixture.root.join("a");
        let child = parent.join("b");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("secret.env"), b"API_KEY=keep\n").unwrap();

        let root_handle = win32::open_root_dir(&fixture.root_string()).unwrap();
        let parent_handle =
            win32::open_relative_dir(&root_handle, std::ffi::OsStr::new("a")).unwrap();
        let child_handle =
            win32::open_relative_dir(&parent_handle, std::ffi::OsStr::new("b")).unwrap();

        assert!(
            std::fs::rename(&fixture.root, fixture.dir.join("root-moved")).is_err(),
            "持有白名单根目录句柄时必须拒绝祖先目录重命名"
        );
        assert!(
            std::fs::rename(&parent, fixture.root.join("a-moved")).is_err(),
            "持有中间目录句柄时必须拒绝直接父目录重命名"
        );

        drop(child_handle);
        drop(parent_handle);
        drop(root_handle);
        assert!(std::fs::rename(&parent, fixture.root.join("a-moved")).is_ok());
    }

    #[test]
    fn legitimate_receipt_three_pass_overwrite_and_by_handle_delete_succeeds() {
        let fixture = Fixture::new("success");
        let bytes = b"SECRET=real-secret-value\n";
        let file = fixture.write("secret.env", bytes);
        let cold = ColdStore::new(&fixture.dir.join("cold-data"), [7u8; 32]).unwrap();
        let blob = cold.put(bytes, Some("application/octet-stream")).unwrap();
        let receipt = fixture.receipt(&file, bytes);
        assert_eq!(blob.blob_id, receipt.cold_blob_id);

        execute_shred(&receipt, &fixture.root_string()).unwrap();
        assert!(!file.exists(), "按句柄删除后文件必须消失");
        assert_eq!(
            cold.get(&receipt.cold_blob_id).unwrap(),
            bytes,
            "加密冷块必须完整可恢复"
        );
    }

    #[test]
    fn selection_requires_sha_and_size_within_limits() {
        let fixture = Fixture::new("selection");
        let bytes = b"API_KEY=real-secret-value\n";
        let file = fixture.write("secret.env", bytes);
        let clean = normalize_path_string(&file.to_string_lossy()).unwrap();
        let verified = read_file_within_root(
            &fixture.root_string(),
            &clean,
            MAX_SCAN_FILE_BYTES,
        )
        .unwrap();
        assert_eq!(verified.bytes, bytes);
        assert!(read_file_within_root(&fixture.root_string(), &clean, 4).is_err());

        let outside = fixture.dir.join("outside.env");
        std::fs::write(&outside, bytes).unwrap();
        let outside_clean = normalize_path_string(&outside.to_string_lossy()).unwrap();
        assert!(read_file_within_root(
            &fixture.root_string(),
            &outside_clean,
            MAX_SCAN_FILE_BYTES
        )
        .is_err());
    }

    #[test]
    fn detected_secret_kind_is_stable_for_env_and_storage_state() {
        let fixture = Fixture::new("detect");
        let env = fixture.write("secrets.env", b"API_KEY=real-secret\n");
        let detected = detect_credential(&env, b"API_KEY=real-secret\n").unwrap();
        assert_eq!(detected.kind, ScanFindingKind::EnvSecret);
        assert_eq!(detected.suggested_entity_type, EntityType::CloudAccount);
        let storage = fixture.write(
            "storage.json",
            br#"{"cookies":[{"domain":".example.com","expires":-1}],"origins":[]}"#,
        );
        let detected = detect_credential(
            &storage,
            br#"{"cookies":[{"domain":".example.com","expires":-1}],"origins":[]}"#,
        )
        .unwrap();
        assert_eq!(detected.kind, ScanFindingKind::StorageState);
        assert_eq!(
            detected.suggested_entity_type,
            EntityType::BrowserContainer
        );
    }
}

#[cfg(test)]
mod anti_infostealer_tests {
    use super::*;

    #[test]
    fn blocks_browser_profiles_dpapi_and_credential_files() {
        let blocked = [
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default",
            r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
            r"C:\Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data",
            r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db",
            r"C:\Users\alice\AppData\Roaming\Opera Software\Opera Stable\Login Data",
            r"C:\Users\alice\AppData\Local\Arc\User Data\Local State",
            r"C:\Users\alice\AppData\Roaming\Microsoft\Protect\S-1-5-21",
            r"C:\Users\alice\AppData\Local\Microsoft\Credentials",
            r"C:\Users\alice\AppData\Local\Microsoft\Vault",
            r"/home/alice/export/Web Data",
            r"/home/alice/export/logins.json",
        ];
        for path in blocked {
            assert!(
                is_forbidden_browser_or_dpapi_path(path),
                "expected forbidden path to be blocked: {path}"
            );
            let err = reject_browser_or_dpapi_path(path).unwrap_err();
            assert_eq!(err.code, crate::ipc::IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("ANTI_INFOSTEALER_BLOCKED"));
        }

        let allowed = [
            r"C:\Users\alice\Desktop\anchor-vault\keys",
            r"/home/alice/projects/anchor-vault/.env",
            r"~/.aws/credentials",
            r"/home/alice/.aws/credentials",
            r"/tmp/my-vault/id_ed25519",
            r"/home/alice/vault/keys",
        ];
        for path in allowed {
            assert!(
                !is_forbidden_browser_or_dpapi_path(path),
                "expected benign path to be allowed: {path}"
            );
        }
    }
}
