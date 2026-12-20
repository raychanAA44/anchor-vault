//! 移动端 `< 10 MiB` 零 Argon2id AutoFill 加密增量索引（Wave R3 · Slice R3-1 / R3-4 单真源收口）。
//!
//! 架构分层：
//! * [`codec`]：薄适配层，直接透传 `anchor_mobile_ffi::autofill` 唯一真源（SSOT），零平行拷贝；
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

/// 透传 `anchor_mobile_ffi::autofill` 单真源（SSOT）并统一映射错误至 [`IpcError`]。
pub mod codec {
    use anchor_mobile_ffi::MobileFfiError;

    use crate::ipc::IpcError;

    pub use anchor_mobile_ffi::autofill::{
        match_domain, normalize_autofill_domain, AutofillEntry, AutofillIndexPayload,
        AUTOFILL_FLAG_ZSTD, AUTOFILL_INDEX_MAGIC, AUTOFILL_INDEX_VERSION,
        MAX_AUTOFILL_INDEX_BYTES,
    };

    fn map_mobile_ffi_err(err: MobileFfiError) -> IpcError {
        IpcError::validation_failed(err.to_string())
    }

    /// 编码并加密 `autofill_index.enc`（委托 `anchor_mobile_ffi::autofill` 单真源实现）。
    pub fn encode_autofill_index(
        payload: &AutofillIndexPayload,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, IpcError> {
        anchor_mobile_ffi::autofill::encode_autofill_index(payload, key)
            .map_err(map_mobile_ffi_err)
    }

    /// 零 Argon2id 直接校验并解密 `autofill_index.enc`（委托 `anchor_mobile_ffi::autofill` 单真源实现）。
    pub fn decode_autofill_index(
        blob: &[u8],
        expected_vault_id: &str,
        key: &[u8; 32],
    ) -> Result<AutofillIndexPayload, IpcError> {
        anchor_mobile_ffi::autofill::decode_autofill_index(blob, expected_vault_id, key)
            .map_err(map_mobile_ffi_err)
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

    #[test]
    fn cross_crate_desktop_autofill_index_roundtrip_and_ffi_query() {
        let payload = AutofillIndexPayload {
            vault_id: "vault_cross_crate_01".to_string(),
            generation: 11,
            exported_at_ms: 1_761_000_000_000,
            entries: vec![
                AutofillEntry {
                    entity_id: "ent_gh".to_string(),
                    domain: "github.com".to_string(),
                    title: "GitHub".to_string(),
                    username: Some("octocat".to_string()),
                    password: "GH-CrossCrate-Pwd!".to_string(),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                    updated_at: 1_761_000_000_000,
                },
                AutofillEntry {
                    entity_id: "ent_uk".to_string(),
                    domain: "bank.co.uk".to_string(),
                    title: "UK Bank".to_string(),
                    username: Some("alice".to_string()),
                    password: "UK-Bank-Pwd!".to_string(),
                    totp_secret: None,
                    updated_at: 1_761_000_000_000,
                },
            ],
        };
        let key = [0x42u8; 32];

        // 桌面端编码 -> anchor-mobile-ffi 原生解码
        let blob = encode_autofill_index(&payload, &key).expect("桌面端编码应成功");
        let mobile_decoded = anchor_mobile_ffi::autofill::decode_autofill_index(
            &blob,
            "vault_cross_crate_01",
            &key,
        )
        .expect("anchor-mobile-ffi 应零 Argon2id 解码成功");
        assert_eq!(mobile_decoded, payload);

        // 桌面端编码 -> anchor-mobile-ffi C-ABI 查询与安全释放
        let vault_id = b"vault_cross_crate_01";
        let query = b"https://app.github.com/login";
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe {
            anchor_mobile_ffi::ffi::av_autofill_query_domain_json(
                blob.as_ptr(),
                blob.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                key.as_ptr(),
                key.len(),
                query.as_ptr(),
                query.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(rc, anchor_mobile_ffi::ffi::AV_FFI_OK);
        assert!(!out_ptr.is_null());
        let json_slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
        let matched: Vec<AutofillEntry> =
            serde_json::from_slice(json_slice).expect("FFI 返回应为合法 JSON");
        unsafe { anchor_mobile_ffi::ffi::av_mobile_free_buffer(out_ptr, out_len) };
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].entity_id, "ent_gh");
        assert_eq!(matched[0].password, "GH-CrossCrate-Pwd!");

        // 多级公共后缀防穿透：查询 co.uk 不得误命中 bank.co.uk
        let mut uk_out_ptr: *mut u8 = std::ptr::null_mut();
        let mut uk_out_len: usize = 0;
        let uk_query = b"co.uk";
        let uk_rc = unsafe {
            anchor_mobile_ffi::ffi::av_autofill_query_domain_json(
                blob.as_ptr(),
                blob.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                key.as_ptr(),
                key.len(),
                uk_query.as_ptr(),
                uk_query.len(),
                &mut uk_out_ptr,
                &mut uk_out_len,
            )
        };
        assert_eq!(uk_rc, anchor_mobile_ffi::ffi::AV_FFI_OK);
        let uk_slice = unsafe { std::slice::from_raw_parts(uk_out_ptr, uk_out_len) };
        let uk_matched: Vec<AutofillEntry> = serde_json::from_slice(uk_slice).unwrap();
        unsafe { anchor_mobile_ffi::ffi::av_mobile_free_buffer(uk_out_ptr, uk_out_len) };
        assert!(uk_matched.is_empty(), "公共后缀 co.uk 严禁误命中 bank.co.uk");
    }

    #[test]
    fn cross_crate_desktop_avdelta_envelope_verified_and_decrypted_by_mobile_ffi() {
        use crate::core::sync::delta::{
            build_delta_envelope, DeltaPayload, DELTA_FORMAT_VERSION, GENESIS_HASH,
        };
        use crate::core::sync::identity::ensure_device_identity;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_cross_crate_delta_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let sync_key = [0x99u8; 32];
        let vault_id = "vault_delta_interop";
        let (envelope_json, expected_pub_b64, expected_device_id) = runtime
            .with_session(|session| {
                let identity = ensure_device_identity(&session.db, &session.cold)?;
                let payload = DeltaPayload {
                    format_version: DELTA_FORMAT_VERSION,
                    vault_id: vault_id.to_string(),
                    device_id: identity.device_id.clone(),
                    device_name: "Desktop-Win11".to_string(),
                    seq_no: 1,
                    created_at: 1_761_000_123_000,
                    ops: Vec::new(),
                    blobs: Vec::new(),
                };
                let envelope = build_delta_envelope(
                    &sync_key,
                    1,
                    GENESIS_HASH,
                    1_761_000_123_000,
                    &payload,
                    &identity,
                )?;
                let json = serde_json::to_vec(&envelope)
                    .map_err(|e| IpcError::storage(format!("序列化测试 envelope 失败: {e}")))?;
                Ok((json, identity.public_key_b64, identity.device_id))
            })
            .expect("构建桌面端 .avdelta 失败");

        // 1) Rust 侧跨 crate 验签与解密双向对齐
        let verified = anchor_mobile_ffi::delta_verify::verify_delta_envelope_json(
            &envelope_json,
            vault_id,
            &expected_device_id,
            1,
            &expected_pub_b64,
        )
        .expect("mobile-ffi 应通过桌面端 .avdelta 验签");
        assert_eq!(verified.vault_id, vault_id);
        assert_eq!(verified.device_id, expected_device_id);
        assert_eq!(verified.seq_no, 1);

        let plaintext = anchor_mobile_ffi::delta_verify::decrypt_verified_delta_json(
            &envelope_json,
            &sync_key,
            vault_id,
            &expected_device_id,
            1,
            GENESIS_HASH,
            &expected_pub_b64,
        )
        .expect("mobile-ffi 应正确解密桌面端 .avdelta 载荷");
        let parsed: serde_json::Value =
            serde_json::from_slice(&plaintext).expect("解密载荷应为合法 JSON");
        assert_eq!(parsed["vault_id"], vault_id);
        assert_eq!(parsed["device_name"], "Desktop-Win11");

        // 2) C-ABI av_delta_verify_envelope 互操作验收
        let rc = unsafe {
            anchor_mobile_ffi::ffi::av_delta_verify_envelope(
                envelope_json.as_ptr(),
                envelope_json.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                expected_device_id.as_ptr(),
                expected_device_id.len(),
                1,
                expected_pub_b64.as_ptr(),
                expected_pub_b64.len(),
            )
        };
        assert_eq!(rc, anchor_mobile_ffi::ffi::AV_FFI_OK);

        // 3) 篡改信封头部字段后必须拒绝（Rust API 与 C-ABI 双重拦截）
        let mut tampered: serde_json::Value = serde_json::from_slice(&envelope_json).unwrap();
        tampered["device_name"] = serde_json::Value::String("Tampered-Device".to_string());
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(
            anchor_mobile_ffi::delta_verify::verify_delta_envelope_json(
                &tampered_bytes,
                vault_id,
                &expected_device_id,
                1,
                &expected_pub_b64,
            )
            .is_err(),
            "篡改 envelope 头部字段后必须验签失败"
        );
        let tampered_rc = unsafe {
            anchor_mobile_ffi::ffi::av_delta_verify_envelope(
                tampered_bytes.as_ptr(),
                tampered_bytes.len(),
                vault_id.as_ptr(),
                vault_id.len(),
                expected_device_id.as_ptr(),
                expected_device_id.len(),
                1,
                expected_pub_b64.as_ptr(),
                expected_pub_b64.len(),
            )
        };
        assert_ne!(tampered_rc, anchor_mobile_ffi::ffi::AV_FFI_OK);

        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }
}
