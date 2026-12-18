//! Phase 3B / Wave R3-2 · `.avdelta` 增量同步 IPC 命令（本地目录默认，可选受控 WebDAV 密文传输）。
//!
//! 所有命令均经 `state.with_session` 锁态门控，从当前已解锁会话派生 `HKDF_DOMAIN_SYNC` 子密钥与 `vault_id`。
//! 默认 `webdav_enabled = false` 时仅操作本地目录与 SQLCipher，不发起任何网络请求；启用 WebDAV 后仅通过白名单通道传输密文分片。

use super::*;

use std::path::{Component, Path, PathBuf};

use crate::core::autofill_index::{self, MAX_AUTOFILL_INDEX_BYTES};
use crate::core::storage::envelope;
use crate::core::sync::engine::{self, SyncEnvironment};
use crate::core::sync::lan_pair;
use crate::ipc::{
    ConfirmLanPairRequest, ExportAutofillIndexRequest, ExportAutofillIndexResponse,
    LanPairSessionDto, ListSyncPeersResponse, SyncConfigDto, SyncConflictEntityIdsResponse,
    SyncDeltaExportResponse, SyncPeerDto, SyncScanApplyResponse, TrustSyncPeerRequest,
    UpdateSyncConfigRequest,
};

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_get_config(
    state: State<'_, VaultRuntime>,
) -> Result<SyncConfigDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::get_config(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_update_config(
    state: State<'_, VaultRuntime>,
    request: UpdateSyncConfigRequest,
) -> Result<SyncConfigDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::update_config(&env, request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_list_peers(
    state: State<'_, VaultRuntime>,
) -> Result<ListSyncPeersResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::list_peers(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_trust_peer(
    state: State<'_, VaultRuntime>,
    request: TrustSyncPeerRequest,
) -> Result<SyncPeerDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::trust_peer(&env, request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_export_delta(
    state: State<'_, VaultRuntime>,
) -> Result<SyncDeltaExportResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::export_delta(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_scan_and_apply(
    state: State<'_, VaultRuntime>,
) -> Result<SyncScanApplyResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        let response = engine::scan_and_apply(&env)?;
        if response.applied_ops > 0 || response.conflicts_staged > 0 {
            refresh_index(session)?;
        }
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_dir_status(
    state: State<'_, VaultRuntime>,
) -> Result<engine::CloudDirSyncStatusDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::cloud_dir_sync_status(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_list_conflict_entity_ids(
    state: State<'_, VaultRuntime>,
) -> Result<SyncConflictEntityIdsResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::list_conflict_entity_ids(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_create_lan_pair_session(
    state: State<'_, VaultRuntime>,
    ttl_secs: Option<u64>,
) -> Result<LanPairSessionDto, IpcError> {
    super::assert_sensitive_action_allowed(&state, "sync_create_lan_pair_session")?;
    state.with_session(|session| {
        let (_sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        lan_pair::create_lan_pair_session(
            &session.db,
            &session.cold,
            &vault_id,
            ttl_secs,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_confirm_lan_pair(
    state: State<'_, VaultRuntime>,
    request: ConfirmLanPairRequest,
) -> Result<SyncPeerDto, IpcError> {
    super::assert_sensitive_action_allowed(&state, "sync_confirm_lan_pair")?;
    state.with_session(|session| {
        let (_sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        lan_pair::confirm_lan_pair(
            &session.db,
            &session.cold,
            &vault_id,
            request,
            envelope::now_millis(),
        )
    })
}

const META_AUTOFILL_EXPORT_GEN: &str = "autofill_export_generation";

fn resolve_autofill_output_path(
    data_dir: &Path,
    raw: Option<&str>,
) -> Result<PathBuf, IpcError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(data_dir.join("mobile").join("autofill_index.enc"));
    };
    if trimmed.contains('\0') {
        return Err(IpcError::invalid_argument("autofill_index 输出路径包含非法 NUL 字节"));
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(IpcError::invalid_argument(
                "autofill_index 输出路径禁止包含父目录穿越（..）",
            ));
        }
    }
    let candidate = if path.is_absolute() {
        path
    } else {
        data_dir.join(path)
    };
    if let Some(file_name) = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        if matches!(
            file_name.as_str(),
            "vault.db"
                | "vault.db-wal"
                | "vault.db-shm"
                | "vault.envelope"
                | "vault.envelope.bak"
                | "vault.envelope.pending"
                | "vault.envelope.json"
                | "vault.bio_slot.json"
                | "vault.lock"
        ) {
            return Err(IpcError::invalid_argument(
                "autofill_index 输出路径禁止覆盖金库核心文件",
            ));
        }
    }
    let protected_dirs = [
        data_dir.join("cold"),
        data_dir.join("blobs"),
        data_dir.join("snapshots"),
    ];
    for protected in &protected_dirs {
        if candidate == *protected || candidate.starts_with(protected) {
            return Err(IpcError::invalid_argument(
                "autofill_index 输出路径禁止写入金库受保护子目录（cold/blobs/snapshots）",
            ));
        }
    }
    Ok(candidate)
}

pub(crate) fn export_autofill_index_inner(
    state: &VaultRuntime,
    request: ExportAutofillIndexRequest,
) -> Result<ExportAutofillIndexResponse, IpcError> {
    super::assert_sensitive_action_allowed(state, "export_autofill_index")?;
    state.with_session(|session| {
        let (autofill_key, vault_id) = state.derive_autofill_context(&session.db)?;
        let target_path =
            resolve_autofill_output_path(state.data_dir(), request.output_path.as_deref())?;
        let prev_gen = session
            .db
            .query_optional_text(&format!(
                "SELECT value FROM _meta WHERE key = '{META_AUTOFILL_EXPORT_GEN}';"
            ))
            .map_err(|err| IpcError::storage(format!("读取 autofill_export_generation 失败: {err}")))?
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let generation = prev_gen.saturating_add(1);
        let now_ms = envelope::now_millis();

        let payload = autofill_index::build_from_db(
            &session.db,
            &session.cold,
            &vault_id,
            generation,
            now_ms,
        )?;
        let entry_count = payload.entries.len() as u64;
        let blob = autofill_index::encode_autofill_index(&payload, &autofill_key)?;
        autofill_index::write_autofill_index_atomic(&target_path, &blob)?;

        let gen_str = generation.to_string();
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                [META_AUTOFILL_EXPORT_GEN, gen_str.as_str()],
            )
            .map_err(|err| IpcError::storage(format!("写入 autofill_export_generation 失败: {err}")))?;

        Ok(ExportAutofillIndexResponse {
            output_path: target_path.to_string_lossy().to_string(),
            vault_id,
            generation,
            entry_count,
            size_bytes: blob.len() as u64,
            max_bytes: MAX_AUTOFILL_INDEX_BYTES as u64,
            exported_at_ms: now_ms,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_export_autofill_index(
    state: State<'_, VaultRuntime>,
    request: ExportAutofillIndexRequest,
) -> Result<ExportAutofillIndexResponse, IpcError> {
    export_autofill_index_inner(&state, request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::{self, MasterKey};
    use crate::core::entities::{
        EntityAttributes, PlatformAccountAttributes, PlatformAccountStatus, SecretKind, SecretRef,
        ServiceType,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::IpcErrorCode;
    use std::sync::Mutex;

    static MASK_TEST_MUTEX: Mutex<()> = Mutex::new(());

    struct MaskRestoreGuard;
    impl Drop for MaskRestoreGuard {
        fn drop(&mut self) {
            let _ = super::super::set_masking_mode_inner(super::super::V6MaskingMode::Balanced);
        }
    }

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let mut rnd = [0u8; 8];
            let _ = getrandom::getrandom(&mut rnd);
            let dir = std::env::temp_dir().join(format!(
                "anchor_cmd_sync_{tag}_{}",
                crypto::hex_encode(&rnd)
            ));
            std::fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_unlocked_runtime(tag: &str) -> (TempDirGuard, VaultRuntime) {
        let dir = TempDirGuard::new(tag);
        let keys = VaultKeys::from_root_key(&MasterKey::from_bytes([0x42u8; 32]), &[0x24u8; 16])
            .expect("vault keys");
        let rt = VaultRuntime::open_dev(&dir.0, keys).expect("open_dev");
        (dir, rt)
    }

    fn insert_platform_account(
        rt: &VaultRuntime,
        id: &str,
        title: &str,
        login_url: &str,
        password: &str,
        status: PlatformAccountStatus,
        archived_at: Option<i64>,
    ) {
        rt.with_session(|session| {
            let blob = session
                .cold
                .put(password.as_bytes(), None)
                .map_err(IpcError::storage)?;
            let attrs = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: title.to_string(),
                service_type: ServiceType::SocialCustom,
                login_url: Some(login_url.to_string()),
                login_method: None,
                primary_email_id: None,
                handle: Some("alice@example.com".to_string()),
                password_ref: Some(SecretRef {
                    kind: SecretKind::Password,
                    cold_blob_id: blob.blob_id,
                    hint: None,
                }),
                password_hint: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                security_questions: Vec::new(),
                registration_identity_id: None,
                registration_address_snapshot: None,
                registration_postal_code: None,
                registration_ip_snapshot_id: None,
                registered_at: None,
                container_id: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                subscription: None,
                status: Some(status.clone()),
                notes: None,
            });
            let attrs_json = serde_json::to_string(&attrs).expect("serialize attrs");
            let row_status = match status {
                PlatformAccountStatus::Banned => "banned",
                PlatformAccountStatus::Archived => "archived",
                _ => "normal",
            };
            let lifecycle_str = match status {
                PlatformAccountStatus::Banned => "banned",
                PlatformAccountStatus::Archived => "archived",
                _ => "active",
            };
            let now = envelope::now_millis();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO entities \
                     (id, entity_type, display_name, attributes_json, status, lifecycle_status, archived_at, created_at, updated_at) \
                     VALUES (?1, 'platform_account', ?2, ?3, ?4, ?5, ?6, ?7, ?7);",
                    rusqlite::params![id, title, attrs_json, row_status, lifecycle_str, archived_at, now],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
            Ok(())
        })
        .expect("insert entity");
    }

    #[test]
    fn export_autofill_index_blocked_in_full_mask_mode() {
        let _lock = MASK_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = MaskRestoreGuard;
        let (_dir, rt) = make_unlocked_runtime("full_mask");
        super::super::set_masking_mode_inner(super::super::V6MaskingMode::Full)
            .expect("set full mask");

        let err = export_autofill_index_inner(&rt, ExportAutofillIndexRequest::default())
            .expect_err("full mask must block autofill export");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"),
            "expected PRIVACY_MASK_BLOCKED detail, got {:?}",
            err.detail
        );
    }

    #[test]
    fn export_autofill_index_roundtrip_zero_argon2id_and_excludes_archived() {
        let _lock = MASK_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = MaskRestoreGuard;
        super::super::set_masking_mode_inner(super::super::V6MaskingMode::Balanced)
            .expect("set balanced");
        let (_dir, rt) = make_unlocked_runtime("roundtrip");

        insert_platform_account(
            &rt,
            "ent-active-1",
            "GitHub",
            "https://github.com/login",
            "gh-pass-active-01",
            PlatformAccountStatus::Active,
            None,
        );
        insert_platform_account(
            &rt,
            "ent-archived-1",
            "OldSite",
            "https://old.example.com",
            "old-pass-99",
            PlatformAccountStatus::Archived,
            Some(1_700_000_000_000),
        );
        insert_platform_account(
            &rt,
            "ent-banned-1",
            "BannedSite",
            "https://banned.example.com",
            "banned-pass-99",
            PlatformAccountStatus::Banned,
            None,
        );

        let resp = export_autofill_index_inner(&rt, ExportAutofillIndexRequest::default())
            .expect("export autofill index");
        assert_eq!(resp.entry_count, 1);
        assert_eq!(resp.generation, 1);
        assert_eq!(resp.max_bytes, MAX_AUTOFILL_INDEX_BYTES as u64);

        let raw_bytes = std::fs::read(&resp.output_path).expect("read exported file");
        assert_eq!(raw_bytes.len() as u64, resp.size_bytes);

        // 零 Argon2id 解密复验：直接使用 derive_autofill_context 派生的 32B autofill_key
        let (autofill_key, vault_id) = rt
            .with_session(|session| rt.derive_autofill_context(&session.db))
            .expect("derive autofill context");
        assert_eq!(vault_id, resp.vault_id);

        let decoded = autofill_index::decode_autofill_index(&raw_bytes, &vault_id, &autofill_key)
            .expect("decode autofill index without argon2id");
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].entity_id, "ent-active-1");
        assert_eq!(decoded.entries[0].domain, "github.com");
        assert_eq!(decoded.entries[0].password, "gh-pass-active-01");
    }

    #[test]
    fn export_autofill_index_rejects_path_traversal_and_vault_core_targets() {
        let _lock = MASK_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = MaskRestoreGuard;
        super::super::set_masking_mode_inner(super::super::V6MaskingMode::Balanced)
            .expect("set balanced");
        let (dir, rt) = make_unlocked_runtime("path_guard");

        for bad_path in [
            "../escape/autofill_index.enc".to_string(),
            dir.0.join("vault.db").to_string_lossy().to_string(),
            dir.0.join("vault.envelope").to_string_lossy().to_string(),
            dir.0.join("vault.envelope.bak").to_string_lossy().to_string(),
            dir.0.join("vault.envelope.pending").to_string_lossy().to_string(),
            dir.0.join("vault.envelope.json").to_string_lossy().to_string(),
            dir.0.join("vault.bio_slot.json").to_string_lossy().to_string(),
            dir.0.join("vault.lock").to_string_lossy().to_string(),
            dir.0.join("cold").join("autofill_index.enc").to_string_lossy().to_string(),
            dir.0.join("blobs").join("autofill_index.enc").to_string_lossy().to_string(),
        ] {
            let err = export_autofill_index_inner(
                &rt,
                ExportAutofillIndexRequest {
                    output_path: Some(bad_path.clone()),
                },
            )
            .expect_err(&format!("path {bad_path} must be rejected"));
            assert_eq!(err.code, IpcErrorCode::InvalidArgument);
        }
    }
}
