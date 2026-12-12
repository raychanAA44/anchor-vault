//! 移动端 `< 10 MiB` 零 Argon2id AutoFill 加密增量索引（Wave R3 · Slice R3-1）。
//!
//! 架构分层（为 Slice R3-4 `crates/anchor-mobile-ffi` 单真源下沉预留零复制边界）：
//! * [`codec`]：纯 Rust 零 Tauri / 零 SQLite 编解码与域名安全边界匹配层；
//! * 顶层适配函数：从 SQLCipher + `ColdStore` 采集活跃可填充凭据，以及防符号链接/重解析点的原子落盘。
//!
//! 二进制布局：
//! `[magic: 4B "AVAF"][version: u8 = 1][flags: u32 LE][vault_id_len: u16 LE][vault_id: UTF-8]`
//! `[generation: u64 LE][nonce: 24B XNonce][XChaCha20-Poly1305 ciphertext || 16B tag]`
//!
//! AAD 强绑定 `magic || version || flags || vault_id_len || vault_id || generation`，
//! 移动端系统 Keystore/Keychain 托管 32B `autofill_key`（`HKDF_DOMAIN_AUTOFILL = "av.v1.autofill"`），
//! 解密全程**零 Argon2id 调用**。

#![allow(dead_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::params;
use zeroize::Zeroizing;

use crate::core::entities::{EntityAttributes, PlatformAccountStatus, SecretKind};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::IpcError;

#[allow(unused_imports)]
pub use codec::{
    decode_autofill_index, encode_autofill_index, match_domain, normalize_autofill_domain,
    AutofillEntry, AutofillIndexPayload, AUTOFILL_FLAG_ZSTD, AUTOFILL_INDEX_MAGIC,
    AUTOFILL_INDEX_VERSION, MAX_AUTOFILL_INDEX_BYTES,
};

/// 纯 Rust 零 Tauri / 零 SQLite 的 AutoFill 索引编解码与域名匹配层。
pub mod codec {
    use std::io::Read;

    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use serde::{Deserialize, Serialize};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use crate::ipc::IpcError;

    pub const AUTOFILL_INDEX_MAGIC: &[u8; 4] = b"AVAF";
    pub const AUTOFILL_INDEX_VERSION: u8 = 1;
    pub const AUTOFILL_FLAG_ZSTD: u32 = 1 << 0;
    pub const MAX_AUTOFILL_INDEX_BYTES: usize = 10 * 1024 * 1024;
    const NONCE_LEN: usize = 24;
    const TAG_LEN: usize = 16;
    /// 解压后明文 JSON 硬上限，防恶意压缩炸弹导致移动端扩展 OOM。
    const MAX_DECOMPRESSED_JSON_BYTES: u64 = (MAX_AUTOFILL_INDEX_BYTES as u64) * 4;

    /// 单条移动端自动填充凭据（零恢复码/PIN/CVV/邮件正文；Debug 全脱敏）。
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    pub struct AutofillEntry {
        pub entity_id: String,
        pub domain: String,
        pub title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totp_secret: Option<String>,
        pub updated_at: i64,
    }

    impl std::fmt::Debug for AutofillEntry {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AutofillEntry")
                .field("entity_id", &self.entity_id)
                .field("domain", &self.domain)
                .field("title", &self.title)
                .field("username", &self.username)
                .field("password", &"<redacted>")
                .field(
                    "totp_secret",
                    &self.totp_secret.as_ref().map(|_| "<redacted>"),
                )
                .field("updated_at", &self.updated_at)
                .finish()
        }
    }

    /// 移动端 AutoFill 加密增量索引明文负载（离开作用域自动清零）。
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    pub struct AutofillIndexPayload {
        pub vault_id: String,
        pub generation: u64,
        pub exported_at_ms: i64,
        #[serde(default)]
        pub entries: Vec<AutofillEntry>,
    }

    impl std::fmt::Debug for AutofillIndexPayload {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AutofillIndexPayload")
                .field("vault_id", &self.vault_id)
                .field("generation", &self.generation)
                .field("exported_at_ms", &self.exported_at_ms)
                .field("entry_count", &self.entries.len())
                .field("entries", &self.entries)
                .finish()
        }
    }

    fn build_header(vault_id: &str, generation: u64, flags: u32) -> Result<Vec<u8>, IpcError> {
        let vault_id_bytes = vault_id.as_bytes();
        if vault_id_bytes.is_empty() || vault_id_bytes.len() > u16::MAX as usize {
            return Err(IpcError::validation_failed(
                "autofill_index vault_id 长度非法",
            ));
        }
        let mut header = Vec::with_capacity(4 + 1 + 4 + 2 + vault_id_bytes.len() + 8);
        header.extend_from_slice(AUTOFILL_INDEX_MAGIC);
        header.push(AUTOFILL_INDEX_VERSION);
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&(vault_id_bytes.len() as u16).to_le_bytes());
        header.extend_from_slice(vault_id_bytes);
        header.extend_from_slice(&generation.to_le_bytes());
        Ok(header)
    }

    /// 编码并加密 `autofill_index.enc`（zstd 压缩 + XChaCha20-Poly1305 + 头部 AAD）。
    /// 总输出严格 `<= 10 MiB`（`MAX_AUTOFILL_INDEX_BYTES`），超限直接拒绝。
    pub fn encode_autofill_index(
        payload: &AutofillIndexPayload,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, IpcError> {
        let header = build_header(&payload.vault_id, payload.generation, AUTOFILL_FLAG_ZSTD)?;
        let raw_json = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|e| IpcError::storage(format!("autofill_index JSON 序列化失败: {e}")))?,
        );
        let compressed = Zeroizing::new(
            zstd::bulk::compress(&raw_json, 3)
                .map_err(|e| IpcError::storage(format!("autofill_index zstd 压缩失败: {e}")))?,
        );

        let total_len = header
            .len()
            .saturating_add(NONCE_LEN)
            .saturating_add(compressed.len())
            .saturating_add(TAG_LEN);
        if total_len > MAX_AUTOFILL_INDEX_BYTES {
            return Err(IpcError::validation_failed(format!(
                "autofill_index.enc 封装体积超限: {total_len} bytes > {MAX_AUTOFILL_INDEX_BYTES} bytes (10 MiB)"
            )));
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| IpcError::storage(format!("随机 XNonce 生成失败: {e}")))?;
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| IpcError::storage("XChaCha20-Poly1305 初始化失败"))?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: compressed.as_slice(),
                    aad: header.as_slice(),
                },
            )
            .map_err(|_| IpcError::storage("autofill_index AEAD 加密失败"))?;

        let mut out = Vec::with_capacity(header.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        if out.len() > MAX_AUTOFILL_INDEX_BYTES {
            return Err(IpcError::validation_failed(
                "autofill_index.enc 实际输出超过 10 MiB 硬上限",
            ));
        }
        Ok(out)
    }

    /// 零 Argon2id 直接校验并解密 `autofill_index.enc`。
    /// 任何体积越界、魔数/版本异常、密文翻 bit、错密钥或错 `vault_id` AAD 均统一拒绝。
    pub fn decode_autofill_index(
        blob: &[u8],
        expected_vault_id: &str,
        key: &[u8; 32],
    ) -> Result<AutofillIndexPayload, IpcError> {
        if blob.len() > MAX_AUTOFILL_INDEX_BYTES {
            return Err(IpcError::validation_failed(format!(
                "autofill_index.enc 体积超过 10 MiB 硬上限: {} bytes",
                blob.len()
            )));
        }
        // 最小长度：magic(4) + ver(1) + flags(4) + id_len(2) + id(>=1) + gen(8) + nonce(24) + tag(16)
        if blob.len() < 4 + 1 + 4 + 2 + 1 + 8 + NONCE_LEN + TAG_LEN {
            return Err(IpcError::validation_failed("autofill_index.enc 长度不足"));
        }
        if &blob[..4] != AUTOFILL_INDEX_MAGIC {
            return Err(IpcError::validation_failed("autofill_index.enc 魔数不匹配"));
        }
        if blob[4] != AUTOFILL_INDEX_VERSION {
            return Err(IpcError::validation_failed(format!(
                "不支持的 autofill_index.enc 版本: {}",
                blob[4]
            )));
        }
        let flags = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]);
        if (flags & !AUTOFILL_FLAG_ZSTD) != 0 {
            return Err(IpcError::validation_failed(format!(
                "未知的 autofill_index.enc 标志位: {flags:#x}"
            )));
        }
        let vault_id_len = u16::from_le_bytes([blob[9], blob[10]]) as usize;
        let header_len = 11usize.saturating_add(vault_id_len).saturating_add(8);
        if vault_id_len == 0 || blob.len() < header_len + NONCE_LEN + TAG_LEN {
            return Err(IpcError::validation_failed("autofill_index.enc 头部截断"));
        }
        let vault_id_str = std::str::from_utf8(&blob[11..11 + vault_id_len])
            .map_err(|_| IpcError::validation_failed("autofill_index.enc vault_id 非法 UTF-8"))?;
        if vault_id_str != expected_vault_id {
            return Err(IpcError::validation_failed(
                "autofill_index.enc vault_id 与目标金库不匹配",
            ));
        }
        let gen_offset = 11 + vault_id_len;
        let header_generation = u64::from_le_bytes(
            blob[gen_offset..gen_offset + 8]
                .try_into()
                .map_err(|_| IpcError::validation_failed("autofill_index.enc generation 截断"))?,
        );

        let header = &blob[..header_len];
        let nonce_bytes = &blob[header_len..header_len + NONCE_LEN];
        let ciphertext = &blob[header_len + NONCE_LEN..];

        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| IpcError::validation_failed("autofill_index 解密密钥非法"))?;
        let decrypted = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce_bytes),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| {
                    IpcError::validation_failed("autofill_index.enc 验签解密失败（密钥错误或数据已篡改）")
                })?,
        );

        let json_bytes = if (flags & AUTOFILL_FLAG_ZSTD) != 0 {
            let decoder = zstd::stream::read::Decoder::new(decrypted.as_slice())
                .map_err(|e| IpcError::validation_failed(format!("zstd 解压器初始化失败: {e}")))?;
            let mut limited = decoder.take(MAX_DECOMPRESSED_JSON_BYTES + 1);
            let mut out = Zeroizing::new(Vec::new());
            limited
                .read_to_end(&mut out)
                .map_err(|e| IpcError::validation_failed(format!("autofill_index 解压失败: {e}")))?;
            if out.len() as u64 > MAX_DECOMPRESSED_JSON_BYTES {
                return Err(IpcError::validation_failed(
                    "autofill_index 解压后体积超过安全上限",
                ));
            }
            out
        } else {
            decrypted
        };

        let payload: AutofillIndexPayload = serde_json::from_slice(&json_bytes)
            .map_err(|e| IpcError::validation_failed(format!("autofill_index JSON 解析失败: {e}")))?;
        if payload.vault_id != expected_vault_id || payload.generation != header_generation {
            return Err(IpcError::validation_failed(
                "autofill_index 头部元数据与密文负载不一致",
            ));
        }
        Ok(payload)
    }

    /// 规范化域名或 URL：小写化、剥离 scheme/凭据/端口/路径/query/fragment，拒绝 IP 与非法主机名。
    pub fn normalize_autofill_domain(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 2048 {
            return None;
        }
        let after_scheme = if let Some(idx) = trimmed.find("://") {
            let scheme = &trimmed[..idx];
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
            &trimmed[idx + 3..]
        } else if trimmed.contains(':') && !trimmed.contains('/') {
            let prefix = trimmed.split(':').next().unwrap_or("");
            let rest = trimmed.split(':').nth(1).unwrap_or("");
            if prefix.is_empty() || rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            trimmed
        } else {
            trimmed
        };

        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        if host_port.starts_with('[') {
            return None;
        }
        let host = host_port
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if host.is_empty() || host.len() > 253 || !host.contains('.') {
            return None;
        }
        if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return None;
        }
        for label in host.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return None;
            }
        }
        Some(host)
    }

    /// 严格按标签边界判断域名是否匹配：
    /// * 精确一致：`github.com` == `github.com`；
    /// * 注册子域边界：`app.github.com` 命中 `github.com`（`.` 边界，严禁 `evilgithub.com` 误命中 `github.com`）。
    fn host_matches_boundary(entry_host: &str, query_host: &str) -> bool {
        if entry_host == query_host {
            return true;
        }
        if query_host.len() > entry_host.len()
            && query_host.ends_with(entry_host)
            && query_host.as_bytes()[query_host.len() - entry_host.len() - 1] == b'.'
        {
            return true;
        }
        if entry_host.len() > query_host.len()
            && entry_host.ends_with(query_host)
            && entry_host.as_bytes()[entry_host.len() - query_host.len() - 1] == b'.'
        {
            return true;
        }
        false
    }

    /// 在已解密的索引负载中按域名检索匹配凭据（精确匹配优先于子域匹配）。
    pub fn match_domain<'a>(
        payload: &'a AutofillIndexPayload,
        query_domain: &str,
    ) -> Vec<&'a AutofillEntry> {
        let Some(query_host) = normalize_autofill_domain(query_domain) else {
            return Vec::new();
        };
        let mut exact = Vec::new();
        let mut subdomain = Vec::new();
        for entry in &payload.entries {
            let Some(entry_host) = normalize_autofill_domain(&entry.domain) else {
                continue;
            };
            if entry_host == query_host {
                exact.push(entry);
            } else if host_matches_boundary(&entry_host, &query_host) {
                subdomain.push(entry);
            }
        }
        exact.extend(subdomain);
        exact
    }
}

/// 从 SQLCipher 主库与 `ColdStore` 构建活跃凭据 AutoFill 索引负载。
///
/// 采集红线：
/// * 仅纳入 `archived_at IS NULL`、`lifecycle_status NOT IN ('archived', 'deleted_upstream', 'banned')`、
///   `status NOT IN ('archived', 'banned')` 的活跃账号实体；
/// * 仅提取登录密码与可选 TOTP 种子，绝不写入 `backup_codes` / `recovery_key_single` /
///   `payment_pin` / CVV / `mail_messages` / OTP 文本。
pub fn build_from_db(
    db: &SqlCipherDb,
    cold: &ColdStore,
    vault_id: &str,
    generation: u64,
    now_ms: i64,
) -> Result<AutofillIndexPayload, IpcError> {
    if vault_id.trim().is_empty() {
        return Err(IpcError::validation_failed("vault_id 不得为空"));
    }

    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, display_name, attributes_json, updated_at FROM entities \
             WHERE entity_type IN ('platform_account', 'cloud_account') \
               AND archived_at IS NULL \
               AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream', 'banned') \
               AND COALESCE(status, 'normal') NOT IN ('archived', 'banned') \
             ORDER BY updated_at DESC, created_at DESC;",
        )
        .map_err(|e| IpcError::storage(format!("查询 AutoFill 账号实体失败: {e}")))?;

    let rows = stmt
        .query_map(params![], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("遍历 AutoFill 账号实体失败: {e}")))?;

    let mut entries = Vec::new();
    for row in rows.flatten() {
        let (entity_id, display_name, attrs_json, updated_at) = row;
        let Ok(attrs) = serde_json::from_str::<EntityAttributes>(&attrs_json) else {
            continue;
        };
        match attrs {
            EntityAttributes::PlatformAccount(acct) => {
                if matches!(
                    acct.status,
                    Some(PlatformAccountStatus::Banned | PlatformAccountStatus::Archived)
                ) {
                    continue;
                }
                let Some(domain) = acct
                    .login_url
                    .as_deref()
                    .and_then(normalize_autofill_domain)
                else {
                    continue;
                };
                let Some(pwd_ref) = acct.password_ref.as_ref() else {
                    continue;
                };
                if pwd_ref.kind != SecretKind::Password {
                    continue;
                }
                let Ok(pwd_bytes) = cold.get(&pwd_ref.cold_blob_id).map(Zeroizing::new) else {
                    continue;
                };
                let Ok(password) = String::from_utf8(pwd_bytes.to_vec()) else {
                    continue;
                };

                let totp_secret = acct
                    .totp_secret_ref
                    .as_ref()
                    .filter(|r| r.kind == SecretKind::TotpSecret)
                    .and_then(|r| cold.get(&r.cold_blob_id).ok().map(Zeroizing::new))
                    .and_then(|b| String::from_utf8(b.to_vec()).ok());

                entries.push(AutofillEntry {
                    entity_id,
                    domain,
                    title: display_name,
                    username: acct.handle,
                    password,
                    totp_secret,
                    updated_at,
                });
            }
            EntityAttributes::CloudAccount(cloud) => {
                let Some(domain) = normalize_autofill_domain(&cloud.console_url) else {
                    continue;
                };
                let Some(root_ref) = cloud.root_credential_ref.as_ref() else {
                    continue;
                };
                // 严禁把恢复码/备份码/CVV/PIN 等高敏恢复材料写入移动端自动填充索引，严格限定仅允许 Password。
                if root_ref.kind != SecretKind::Password {
                    continue;
                }
                let Ok(pwd_bytes) = cold.get(&root_ref.cold_blob_id).map(Zeroizing::new) else {
                    continue;
                };
                let Ok(password) = String::from_utf8(pwd_bytes.to_vec()) else {
                    continue;
                };
                entries.push(AutofillEntry {
                    entity_id,
                    domain,
                    title: display_name,
                    username: cloud.account_id,
                    password,
                    totp_secret: None,
                    updated_at,
                });
            }
            _ => {}
        }
    }

    Ok(AutofillIndexPayload {
        vault_id: vault_id.to_string(),
        generation,
        exported_at_ms: now_ms,
        entries,
    })
}

fn is_symlink_or_reparse_point(path: &Path) -> Result<bool, IpcError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(IpcError::storage(format!(
                "检查目标路径元数据失败 ({}): {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 两阶段临时文件 + `sync_all` + 原子替换落盘 `autofill_index.enc`，拒绝符号链接与重解析点。
pub fn write_autofill_index_atomic(path: &Path, blob: &[u8]) -> Result<(), IpcError> {
    if blob.len() > MAX_AUTOFILL_INDEX_BYTES {
        return Err(IpcError::validation_failed(format!(
            "autofill_index.enc 超过 10 MiB 硬上限: {} bytes",
            blob.len()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| IpcError::invalid_argument("autofill_index 目标路径缺少父目录"))?;
    if is_symlink_or_reparse_point(parent)? || is_symlink_or_reparse_point(path)? {
        return Err(IpcError::validation_failed(
            "拒绝向符号链接或重解析点写入 autofill_index.enc",
        ));
    }
    fs::create_dir_all(parent)
        .map_err(|e| IpcError::storage(format!("创建 autofill_index 父目录失败: {e}")))?;
    if is_symlink_or_reparse_point(parent)? {
        return Err(IpcError::validation_failed(
            "autofill_index 父目录为符号链接或重解析点，已拒绝写入",
        ));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("autofill_index.enc");
    let mut nonce = [0u8; 4];
    let _ = getrandom::getrandom(&mut nonce);
    let suffix = u32::from_le_bytes(nonce);
    let tmp_path: PathBuf = parent.join(format!(
        ".{file_name}.tmp.{}.{suffix:08x}",
        std::process::id()
    ));

    if is_symlink_or_reparse_point(&tmp_path)? {
        return Err(IpcError::validation_failed("临时路径为符号链接，已拒绝"));
    }

    let write_res: Result<(), IpcError> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| IpcError::storage(format!("创建 autofill_index 临时文件失败: {e}")))?;
        file.write_all(blob)
            .map_err(|e| IpcError::storage(format!("写入 autofill_index 临时文件失败: {e}")))?;
        file.sync_all()
            .map_err(|e| IpcError::storage(format!("刷盘 autofill_index 临时文件失败: {e}")))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if is_symlink_or_reparse_point(path)? {
        let _ = fs::remove_file(&tmp_path);
        return Err(IpcError::validation_failed(
            "目标文件在替换前变为符号链接或重解析点，已中止",
        ));
    }

    #[cfg(windows)]
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(IpcError::storage(format!(
            "原子替换 autofill_index.enc 失败: {err}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::entities::{
        PlatformAccountAttributes, SecretRef, ServiceType,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::core::storage::sqlcipher::repo;
    use crate::ipc::{IpcErrorCode, UpsertEntityRequest};
    use crate::runtime::VaultRuntime;

    fn sample_payload() -> AutofillIndexPayload {
        AutofillIndexPayload {
            vault_id: "vault_r3_1_demo".to_string(),
            generation: 42,
            exported_at_ms: 1_760_000_000_000,
            entries: vec![
                AutofillEntry {
                    entity_id: "ent_gh_1".to_string(),
                    domain: "github.com".to_string(),
                    title: "GitHub Ops".to_string(),
                    username: Some("ops@anchor.test".to_string()),
                    password: "Gh-Super-Secret-Password-99!".to_string(),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                    updated_at: 1_760_000_000_000,
                },
                AutofillEntry {
                    entity_id: "ent_cf_1".to_string(),
                    domain: "dash.cloudflare.com".to_string(),
                    title: "Cloudflare Prod".to_string(),
                    username: Some("cf@anchor.test".to_string()),
                    password: "Cf-Super-Secret-Password-88!".to_string(),
                    totp_secret: None,
                    updated_at: 1_760_000_000_001,
                },
            ],
        }
    }

    #[test]
    fn roundtrip_encode_and_zero_argon2_decode_succeeds() {
        let master = VaultMasterKeys::from_parts([0x11u8; KEY_LEN], [0x22u8; KEY_LEN]);
        let salt = [0x33u8; SALT_LEN];
        let key = master.derive_autofill_key(&salt).unwrap();

        let payload = sample_payload();
        let blob = encode_autofill_index(&payload, &key).unwrap();
        assert_eq!(&blob[..4], AUTOFILL_INDEX_MAGIC);
        assert_eq!(blob[4], AUTOFILL_INDEX_VERSION);
        assert!(blob.len() <= MAX_AUTOFILL_INDEX_BYTES);

        let decoded = decode_autofill_index(&blob, "vault_r3_1_demo", &key).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn tampered_ciphertext_wrong_key_or_wrong_vault_id_rejected() {
        let key = [0x44u8; 32];
        let wrong_key = [0x45u8; 32];
        let payload = sample_payload();
        let blob = encode_autofill_index(&payload, &key).unwrap();

        // 1) 密文翻 bit 必拒收
        let mut flipped = blob.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(decode_autofill_index(&flipped, "vault_r3_1_demo", &key).is_err());

        // 2) 错密钥必拒收
        assert!(decode_autofill_index(&blob, "vault_r3_1_demo", &wrong_key).is_err());

        // 3) 错 vault_id AAD 必拒收
        assert!(decode_autofill_index(&blob, "vault_other_999", &key).is_err());
    }

    #[test]
    fn oversized_10mib_payload_is_blocked_on_encode_and_decode() {
        let key = [0x55u8; 32];
        // 64 字符集约 6 bit/byte 熵，16 MiB 经 zstd 压缩后仍约 12 MiB > 10 MiB 硬上限。
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut raw = vec![0u8; 16 * 1024 * 1024];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in raw.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = ALPHABET[(*src & 63) as usize];
            }
        }
        let giant_pwd = String::from_utf8(raw).unwrap();
        let payload = AutofillIndexPayload {
            vault_id: "vault_oversized".to_string(),
            generation: 1,
            exported_at_ms: 1,
            entries: vec![AutofillEntry {
                entity_id: "ent_big".to_string(),
                domain: "big.example.com".to_string(),
                title: "Too Big".to_string(),
                username: None,
                password: giant_pwd,
                totp_secret: None,
                updated_at: 1,
            }],
        };

        let encode_err = match encode_autofill_index(&payload, &key) {
            Err(err) => err,
            Ok(blob) => panic!(
                "expected ValidationFailed for oversized payload, got Ok({} bytes)",
                blob.len()
            ),
        };
        assert_eq!(encode_err.code, IpcErrorCode::ValidationFailed);

        let oversized_blob = vec![0u8; MAX_AUTOFILL_INDEX_BYTES + 1];
        let decode_err =
            decode_autofill_index(&oversized_blob, "vault_oversized", &key).unwrap_err();
        assert_eq!(decode_err.code, IpcErrorCode::ValidationFailed);
    }

    #[test]
    fn domain_matching_enforces_label_boundary_against_lookalike_domains() {
        let payload = sample_payload();

        let exact = match_domain(&payload, "https://github.com/login?next=%2F");
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].entity_id, "ent_gh_1");

        let sub = match_domain(&payload, "APP.GITHUB.COM:8443/oauth");
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].entity_id, "ent_gh_1");

        // 严格防 lookalike 域名越界匹配
        let evil = match_domain(&payload, "evilgithub.com");
        assert!(evil.is_empty(), "evilgithub.com 绝不得命中 github.com");

        let evil_sub = match_domain(&payload, "login.evilgithub.com");
        assert!(evil_sub.is_empty());
    }

    #[test]
    fn build_from_sqlcipher_excludes_inactive_entities_and_redacts_debug() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_autofill_db_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let payload = runtime
            .with_session(|session| {
                let put_acct = |name: &str, url: &str, pwd: &str, totp: Option<&str>| -> String {
                    let pwd_blob = session.cold.put(pwd.as_bytes(), Some("text/plain")).unwrap();
                    let totp_ref = totp.map(|t| {
                        let b = session.cold.put(t.as_bytes(), Some("text/plain")).unwrap();
                        SecretRef {
                            kind: SecretKind::TotpSecret,
                            cold_blob_id: b.blob_id,
                            hint: None,
                        }
                    });
                    let backup_blob = session
                        .cold
                        .put(b"RECOVERY-CODE-DO-NOT-EXPORT", Some("text/plain"))
                        .unwrap();
                    let ent = repo::upsert_entity_with_pwd_hmac(
                        &session.db,
                        &session.cold,
                        &UpsertEntityRequest {
                            id: None,
                            display_name: name.to_string(),
                            region_code: None,
                            group_ids: Vec::new(),
                            status: None,
                            tags: Vec::new(),
                            attributes: EntityAttributes::PlatformAccount(
                                PlatformAccountAttributes {
                                    platform_name: name.to_string(),
                                    service_type: ServiceType::SocialCustom,
                                    login_url: Some(url.to_string()),
                                    login_method: None,
                                    primary_email_id: None,
                                    handle: Some(format!("{name}@example.com")),
                                    password_ref: Some(SecretRef {
                                        kind: SecretKind::Password,
                                        cold_blob_id: pwd_blob.blob_id,
                                        hint: None,
                                    }),
                                    password_hint: None,
                                    totp_secret_ref: totp_ref,
                                    backup_codes_ref: Some(SecretRef {
                                        kind: SecretKind::BackupCodes,
                                        cold_blob_id: backup_blob.blob_id,
                                        hint: None,
                                    }),
                                    security_questions: Vec::new(),
                                    registration_identity_id: None,
                                    registration_address_snapshot: None,
                                    registration_postal_code: None,
                                    registration_ip_snapshot_id: None,
                                    registered_at: None,
                                    container_id: None,
                                    status: Some(PlatformAccountStatus::Active),
                                    subscription: None,
                                    session_state_ref: None,
                                    cookie_ttl_summary: None,
                                    notes: None,
                                },
                            ),
                            change_source: None,
                            note: None,
                        },
                        &session.pwd_hmac,
                    )
                    .unwrap();
                    ent.id
                };

                let active_id = put_acct(
                    "ActiveGitHub",
                    "https://github.com/login",
                    "Active-Pwd-777!",
                    Some("TOTP-SECRET-888"),
                );
                let archived_id = put_acct(
                    "ArchivedGitHub",
                    "https://github.com/login",
                    "Archived-Pwd-111!",
                    None,
                );
                let deleted_id = put_acct(
                    "DeletedGitHub",
                    "https://github.com/login",
                    "Deleted-Pwd-222!",
                    None,
                );
                let banned_id = put_acct(
                    "BannedGitHub",
                    "https://github.com/login",
                    "Banned-Pwd-333!",
                    None,
                );

                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'archived' WHERE id = ?1;",
                        params![archived_id],
                    )
                    .unwrap();
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'deleted_upstream' WHERE id = ?1;",
                        params![deleted_id],
                    )
                    .unwrap();
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'banned', status = 'banned' WHERE id = ?1;",
                        params![banned_id],
                    )
                    .unwrap();

                let built = build_from_db(
                    &session.db,
                    &session.cold,
                    "vault_sql_test",
                    7,
                    1_760_000_000_000,
                )?;
                assert_eq!(built.entries.len(), 1);
                assert_eq!(built.entries[0].entity_id, active_id);
                assert_eq!(built.entries[0].password, "Active-Pwd-777!");
                assert_eq!(
                    built.entries[0].totp_secret.as_deref(),
                    Some("TOTP-SECRET-888")
                );
                Ok(built)
            })
            .unwrap();

        // Debug 输出严禁泄露密码或 TOTP 种子
        let debug_str = format!("{payload:?}");
        assert!(!debug_str.contains("Active-Pwd-777!"));
        assert!(!debug_str.contains("TOTP-SECRET-888"));
        assert!(debug_str.contains("<redacted>"));

        // 原子写盘并读回解密验证
        let key = [0x66u8; 32];
        let blob = encode_autofill_index(&payload, &key).unwrap();
        let target_path = dir.join("autofill_index.enc");
        write_autofill_index_atomic(&target_path, &blob).unwrap();
        let disk_bytes = fs::read(&target_path).unwrap();
        assert_eq!(disk_bytes, blob);
        let decoded = decode_autofill_index(&disk_bytes, "vault_sql_test", &key).unwrap();
        assert_eq!(decoded, payload);

        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }
}
