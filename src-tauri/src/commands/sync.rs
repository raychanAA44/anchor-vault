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
pub async fn vault_sync_export_delta(
    state: State<'_, VaultRuntime>,
) -> Result<SyncDeltaExportResponse, IpcError> {
    export_delta_async(state.inner()).await
}

/// RD-R5.5-04 三段式导出：短持锁拍快照并记 `session_epoch` → `spawn_blocking`
/// 锁外写本地分片并推送 WebDAV → epoch 核验后短持锁单事务提交。
/// 挂起的远端 I/O 不再持有会话锁，期间 `vault_lock()` 可立即完成；
/// 锁屏后阶段 3 返回 `CryptoLocked` 且零写入导出基线与同步水位。
pub(crate) async fn export_delta_async(
    runtime: &VaultRuntime,
) -> Result<SyncDeltaExportResponse, IpcError> {
    let epoch = runtime.session_epoch();
    let prep = runtime.with_session(|session| {
        let (sync_key, vault_id) = runtime.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: runtime.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::prepare_export_delta(&env)
    })?;
    let (prep, upload) = tauri::async_runtime::spawn_blocking(move || {
        let result = engine::execute_export_upload(&prep);
        (prep, result)
    })
    .await
    .map_err(|err| {
        IpcError::new(
            crate::ipc::IpcErrorCode::Internal,
            format!("同步上传任务失败: {err}"),
        )
    })?;
    upload?;
    runtime.with_session_epoch_checked(epoch, |session, _epoch| {
        runtime.ensure_session_epoch(epoch)?;
        let (sync_key, vault_id) = runtime.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: runtime.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::commit_export_delta(&env, &prep)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_sync_scan_and_apply(
    state: State<'_, VaultRuntime>,
) -> Result<SyncScanApplyResponse, IpcError> {
    scan_and_apply_async(state.inner()).await
}

/// RD-R5.5-04 三段式拉取应用：短持锁拍快照并记 `session_epoch` →
/// `spawn_blocking` 锁外拉取 WebDAV 密文分片落本地缓存 → epoch 核验后
/// 短持锁扫描公告、应用增量并按需刷新索引。
pub(crate) async fn scan_and_apply_async(
    runtime: &VaultRuntime,
) -> Result<SyncScanApplyResponse, IpcError> {
    let epoch = runtime.session_epoch();
    let prep = runtime.with_session(|session| {
        let (sync_key, vault_id) = runtime.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: runtime.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::prepare_pull(&env)
    })?;
    let (prep, pull) = tauri::async_runtime::spawn_blocking(move || {
        let result = engine::execute_pull(&prep);
        (prep, result)
    })
    .await
    .map_err(|err| {
        IpcError::new(
            crate::ipc::IpcErrorCode::Internal,
            format!("同步拉取任务失败: {err}"),
        )
    })?;
    pull?;
    runtime.with_session_epoch_checked(epoch, |session, _epoch| {
        runtime.ensure_session_epoch(epoch)?;
        let (sync_key, vault_id) = runtime.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: runtime.data_dir(),
            now_ms: envelope::now_millis(),
        };
        let response = engine::commit_pull(&env, &prep)?;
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

    /// RD-R5.5-04 gated WebDAV mock：首个连接读完请求后挂起，直到测试释放；
    /// 后续连接按方法立即回最小响应。端点为 `http://127.0.0.1:<port>`，仅在
    /// `cfg(test)` 下合法（生产解析只允许 https 且强制 127.0.0.1 环回）。
    fn spawn_gated_webdav_mock() -> (
        String,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
            haystack.windows(needle.len()).position(|w| w == needle)
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind gated webdav mock");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking listener");
        let (connected_tx, connected_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut first = true;
            loop {
                if stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                break;
                            }
                            if buf.len() > 64 * 1024 {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let Some(hend) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..hend]).to_string();
                let method = head
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let content_length: usize = head
                    .lines()
                    .filter_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .next()
                    .unwrap_or(0);
                let mut remaining = content_length.saturating_sub(buf.len() - hend);
                while remaining > 0 {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => remaining -= n.min(remaining),
                        Err(_) => break,
                    }
                }
                if first {
                    first = false;
                    let _ = connected_tx.send(());
                    let _ = release_rx.recv();
                }
                let (status, body): (&str, Vec<u8>) = match method.as_str() {
                    "MKCOL" | "PUT" => ("201 Created", Vec::new()),
                    "GET" => ("404 Not Found", Vec::new()),
                    "PROPFIND" => (
                        "207 Multi-Status",
                        br#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"></D:multistatus>"#
                            .to_vec(),
                    ),
                    _ => ("200 OK", Vec::new()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        (
            format!("http://127.0.0.1:{port}/dav/vault"),
            connected_rx,
            release_tx,
            stop,
            handle,
        )
    }

    fn stop_gated_webdav_mock(
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: std::thread::JoinHandle<()>,
    ) {
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = handle.join();
    }

    fn configure_webdav_loopback(rt: &VaultRuntime, sync_dir: &Path, endpoint: &str) {
        std::fs::create_dir_all(sync_dir).expect("create sync dir");
        rt.with_session(|session| {
            let (sync_key, vault_id) = rt.derive_sync_context(&session.db)?;
            let env = SyncEnvironment {
                db: &session.db,
                cold: &session.cold,
                pwd_hmac: &session.pwd_hmac,
                sync_key: &sync_key,
                vault_id: &vault_id,
                data_dir: rt.data_dir(),
                now_ms: envelope::now_millis(),
            };
            engine::update_config(
                &env,
                UpdateSyncConfigRequest {
                    enabled: Some(true),
                    sync_folder_path: Some(sync_dir.to_string_lossy().to_string()),
                    clear_sync_folder: false,
                    device_name: Some("HangNode".to_string()),
                    exclude_mail_messages: None,
                    webdav_enabled: Some(true),
                    webdav_endpoint: Some(endpoint.to_string()),
                    webdav_username: Some("dav_user".to_string()),
                    webdav_password: Some("dav_pass_99".to_string()),
                    clear_webdav_password: false,
                    webdav_tls_pinned_sha256: None,
                },
            )
            .map(|_| ())
        })
        .expect("configure loopback webdav");
    }

    fn read_sync_watermarks(rt: &VaultRuntime) -> (u64, Option<i64>) {
        rt.with_session(|session| {
            let (sync_key, vault_id) = rt.derive_sync_context(&session.db)?;
            let env = SyncEnvironment {
                db: &session.db,
                cold: &session.cold,
                pwd_hmac: &session.pwd_hmac,
                sync_key: &sync_key,
                vault_id: &vault_id,
                data_dir: rt.data_dir(),
                now_ms: envelope::now_millis(),
            };
            let cfg = engine::get_config(&env)?;
            Ok((cfg.last_export_seq, cfg.last_sync_at_ms))
        })
        .expect("read sync watermarks")
    }

    fn reopen_with_fixed_dev_keys(dir: &Path) -> VaultRuntime {
        let keys = VaultKeys::from_root_key(&MasterKey::from_bytes([0x42u8; 32]), &[0x24u8; 16])
            .expect("vault keys");
        VaultRuntime::open_dev(dir, keys).expect("reopen_dev")
    }

    fn run_export_hang_attempt() -> (std::time::Duration, std::time::Duration) {
        let (endpoint, connected_rx, release_tx, stop, server) = spawn_gated_webdav_mock();
        let (dir, rt) = make_unlocked_runtime("export_hang");
        let sync_dir = dir.0.parent().expect("temp parent").join(format!(
            "{}_sync",
            dir.0.file_name().expect("temp name").to_string_lossy()
        ));
        insert_platform_account(
            &rt,
            "ent-hang-export",
            "HangAcct",
            "https://hang.example.com/login",
            "HangPass#123",
            PlatformAccountStatus::Active,
            None,
        );
        configure_webdav_loopback(&rt, &sync_dir, &endpoint);
        let rt = std::sync::Arc::new(rt);

        let rt_thread = rt.clone();
        let handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(export_delta_async(&rt_thread))
        });
        connected_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("WebDAV 请求应到达 gated mock 并挂起");
        // 会话锁探针：直接测 `state` 互斥锁获取耗时（WebDAV 持锁时此处会阻塞）。
        let probe_started = std::time::Instant::now();
        let _ = rt.with_session(|_| Ok(()));
        let probe_elapsed = probe_started.elapsed();
        eprintln!("rd5504 export hang session probe elapsed: {probe_elapsed:?}");
        // 完整 lock() 在独立线程执行并以 5s 超时收口：挂起释放前必须回传，
        // 证明未被在途 WebDAV I/O 阻塞（全量并行下其全局停服调度噪声单独记录）。
        let (lock_tx, lock_rx) = std::sync::mpsc::channel();
        {
            let rt_lock = rt.clone();
            std::thread::spawn(move || {
                let _ = lock_tx.send(rt_lock.lock());
            });
        }
        let lock_started = std::time::Instant::now();
        let lock_elapsed = match lock_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(_) => lock_started.elapsed(),
            Err(_) => panic!("导出挂起期间 lock() 未在 5s 内回传（疑 WebDAV I/O 持锁）"),
        };
        eprintln!("rd5504 export hang lock() elapsed: {lock_elapsed:?}");
        let _ = release_tx.send(());
        let res = handle.join().expect("export thread panicked");
        let err = res.expect_err("锁屏后阶段 3 必须拒绝提交");
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        drop(rt);

        let rt2 = reopen_with_fixed_dev_keys(&dir.0);
        let (seq, synced_at) = read_sync_watermarks(&rt2);
        assert_eq!(seq, 0, "锁屏中止后导出序号水位必须零脏写入");
        assert_eq!(synced_at, None, "锁屏中止后 last_sync_at_ms 必须零脏写入");
        let _ = std::fs::remove_dir_all(&sync_dir);
        stop_gated_webdav_mock(stop, server);
        (probe_elapsed, lock_elapsed)
    }

    #[test]
    fn rd5504_export_webdav_hang_releases_lock_and_lock_aborts_commit() {
        // 全量并行负载下单次墙钟可能被调度尖峰放大；语义断言每次尝试必过，
        // 以会话锁探针为 <100ms 判定口径取最优值，完整 lock() 只要求在释放前
        // 于 5s 内回传（其全局停服耗时单独记录；若 I/O 持锁则探针/回传均阻塞至超时）。
        let mut best_probe: Option<std::time::Duration> = None;
        let mut best_lock: Option<std::time::Duration> = None;
        for _ in 0..3 {
            let (probe, lock_elapsed) = run_export_hang_attempt();
            best_probe = Some(best_probe.map_or(probe, |b| b.min(probe)));
            best_lock = Some(best_lock.map_or(lock_elapsed, |b| b.min(lock_elapsed)));
            if probe < std::time::Duration::from_millis(100) {
                break;
            }
        }
        let best_probe = best_probe.expect("attempts");
        let best_lock = best_lock.expect("attempts");
        eprintln!(
            "rd5504 export hang best session-probe elapsed: {best_probe:?}, lock() elapsed: {best_lock:?}"
        );
        assert!(
            best_probe < std::time::Duration::from_millis(100),
            "挂起期间会话锁探针最佳耗时 {best_probe:?} 应 < 100ms（WebDAV I/O 必须在锁外）"
        );
    }

    fn run_scan_hang_attempt() -> (std::time::Duration, std::time::Duration) {
        let (endpoint, connected_rx, release_tx, stop, server) = spawn_gated_webdav_mock();
        let (dir, rt) = make_unlocked_runtime("scan_hang");
        let sync_dir = dir.0.parent().expect("temp parent").join(format!(
            "{}_sync",
            dir.0.file_name().expect("temp name").to_string_lossy()
        ));
        configure_webdav_loopback(&rt, &sync_dir, &endpoint);
        let rt = std::sync::Arc::new(rt);

        let rt_thread = rt.clone();
        let handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(scan_and_apply_async(&rt_thread))
        });
        connected_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("WebDAV 拉取请求应到达 gated mock 并挂起");
        let probe_started = std::time::Instant::now();
        let _ = rt.with_session(|_| Ok(()));
        let probe_elapsed = probe_started.elapsed();
        eprintln!("rd5504 scan hang session probe elapsed: {probe_elapsed:?}");
        let (lock_tx, lock_rx) = std::sync::mpsc::channel();
        {
            let rt_lock = rt.clone();
            std::thread::spawn(move || {
                let _ = lock_tx.send(rt_lock.lock());
            });
        }
        let lock_started = std::time::Instant::now();
        let lock_elapsed = match lock_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(_) => lock_started.elapsed(),
            Err(_) => panic!("拉取挂起期间 lock() 未在 5s 内回传（疑 WebDAV I/O 持锁）"),
        };
        eprintln!("rd5504 scan hang lock() elapsed: {lock_elapsed:?}");
        let _ = release_tx.send(());
        let res = handle.join().expect("scan thread panicked");
        let err = res.expect_err("锁屏后阶段 3 必须拒绝应用");
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        drop(rt);

        let rt2 = reopen_with_fixed_dev_keys(&dir.0);
        let (seq, synced_at) = read_sync_watermarks(&rt2);
        assert_eq!(seq, 0);
        assert_eq!(synced_at, None, "锁屏中止后拉取水位必须零脏写入");
        let _ = std::fs::remove_dir_all(&sync_dir);
        stop_gated_webdav_mock(stop, server);
        (probe_elapsed, lock_elapsed)
    }

    #[test]
    fn rd5504_scan_webdav_hang_releases_lock_and_lock_aborts_commit() {
        let mut best_probe: Option<std::time::Duration> = None;
        let mut best_lock: Option<std::time::Duration> = None;
        for _ in 0..3 {
            let (probe, lock_elapsed) = run_scan_hang_attempt();
            best_probe = Some(best_probe.map_or(probe, |b| b.min(probe)));
            best_lock = Some(best_lock.map_or(lock_elapsed, |b| b.min(lock_elapsed)));
            if probe < std::time::Duration::from_millis(100) {
                break;
            }
        }
        let best_probe = best_probe.expect("attempts");
        let best_lock = best_lock.expect("attempts");
        eprintln!(
            "rd5504 scan hang best session-probe elapsed: {best_probe:?}, lock() elapsed: {best_lock:?}"
        );
        assert!(
            best_probe < std::time::Duration::from_millis(100),
            "挂起期间会话锁探针最佳耗时 {best_probe:?} 应 < 100ms（WebDAV 拉取必须在锁外）"
        );
    }
}
