//! CH-02 命令层域拆分门面。
//!
//! 保留原 `commands_ch02` 的单测与共享辅助；各域实现位于兄弟子模块，
//! 通过 `pub use` 统一重导出，确保 Tauri command 名称、入参名与返回类型不变。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::core::entities::{
    BrowserContainerAttributes, ChangeSource, CloudAccountAttributes, CloudApiExportFormat,
    ColdBlobRef, ContainerKind, ContainerStatus, EntityAttributes, EntityType, MailChannelProtocol,
    MailChannelRecord, MailChannelTlsMode, ScanWhitelistRoot, SecretKind, SecretRef, ShredReceipt,
    ShredReceiptStatus, SshKeyAttributes, UsageAction, UsageContext, UsageKind, CONTRACT_VERSION,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::staging;
use crate::core::storage::sqlcipher::linked_sqlite_version;
use crate::core::storage::sqlcipher::repo;
use crate::core::{clipboard, crypto};
use crate::core::{paste_compiler, shred_scanner, ssh_workshop};
use crate::ipc::{
    ActivityHeartbeatResponse, AddressFingerprintRequest, AddressFingerprintResponse, AppealLog,
    AppealLogQuery, BackfillPasswordHmacResponse, CheckPassphraseStrengthRequest,
    CheckPassphraseStrengthResponse, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse,
    CommitRegistrationRequest, CommitRegistrationResponse, ConsoleRunRequest, ConsoleRunResponse,
    CreateAppealFromMailRequest, CreateStagingProposalRequest, DatabaseInitResult,
    DeleteEdgeRequest, DeleteEdgeResponse, DeleteEntityRequest, DeleteEntityResponse,
    DeleteMailChannelRequest, DeleteMailChannelResponse, DiscoverUnmanagedMailRequest,
    DiscoverUnmanagedMailResponse, EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery,
    EntitySummary, EnvelopeStatus, FetchMailRemoteImagesRequest, FetchMailRemoteImagesResponse,
    FetchedMailRemoteImage, FieldHistoryEntry, FieldHistoryQuery, ForgeMasterKeyRequest,
    ForgeMasterKeyResponse, GeneratePatternPasswordRequest, GeneratePatternPasswordResponse,
    GetActiveMailOtpRequest, GetMailSanitizedBodyRequest, GraphProjectionResponse, Group,
    ImportEmlRequest, ImportEmlResponse, IpSnapshot, IpSnapshotQuery, IpcError, IpcErrorCode,
    ListMailboxAccountsRequest, ListStagingQuery, LocalToolRequest, LocalToolResponse,
    LockVaultResult, MailChannelView, MailHubSnapshot, MailMessage, MailMessageQuery,
    MailOAuthCompleteRequest, MailOAuthCompleteResponse, MailOAuthLoopbackStatusRequest,
    MailOAuthLoopbackStatusResponse, MailOAuthRefreshRequest, MailOAuthRefreshResponse,
    MailOAuthStartRequest, MailOAuthStartResponse, MailOtpBannerDto, MailRemoteImageFailure,
    MailSanitizedBodyResponse, MailSearchQuery, MarkMailReadRequest, MutationDomain,
    MutationReceipt, OverviewSnapshot, Page, PassphraseStrengthLevel, PassphraseStrengthReport,
    PasswordPatternSummary, PreflightScoreRequest, PreflightScoreResponse, PrivateCopyRequest,
    PrivateCopyResponse, ProbeOllamaResponse, RebindEdgeRequest, RebindEdgeResponse,
    RecordUsageEventRequest, RegistrationDraft, RegistrationDraftQuery, ResolveStagingRequest,
    ResolveStagingResponse, RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse,
    RiskPropagationReport, RollbackFieldRequest, RollbackFieldResponse, RotatePassphraseRequest,
    RotatePassphraseResponse, SaveRegistrationDraftRequest, SealSecretRequest, SecurityPrefs,
    SoftDeleteMailRequest, SoftDeleteMailResponse, StagingProposal, SyncMailChannelRequest,
    SyncMailChannelResponse, UnlockVaultRequest, UnlockVaultResult, UpsertEdgeRequest,
    UpsertEntityRequest, UpsertGroupRequest, UpsertMailChannelRequest,
    UpsertPasswordPatternRequest, UsageEvent, UsageEventQuery, VaultEnvelopeProbeResponse,
    VaultSecurityStatus,
};
use crate::ipc::{
    AddScanWhitelistRootRequest, CommitPasteSlotRequest, CommitPasteSlotResponse,
    CompilePasteRequest, CompilePasteResponse, ExecuteShredRequest, ExecuteShredResponse,
    GenerateSshKeyRequest, GenerateSshKeyResponse, ListShredReceiptsQuery,
    RemoveScanWhitelistRootRequest, RemoveScanWhitelistRootResponse, ScanCredentialFinding,
    ScanWhitelistRequest, ScanWhitelistResponse, SshSignRequest, SshSignResponse,
    StageScannedFilesRequest, StageScannedFilesResponse, StagingAction, StagingEntityItem,
    StagingPayload, StagingSource,
};
use crate::mail::{bridge, ingest};
use crate::runtime::{OAuthPendingEntry, VaultRuntime, VaultSession};
use crate::{local_engine, ollama, password_pattern};

pub mod ai_provider;
mod backup;
mod coding_shield;
mod nhi;
mod dialog;
mod import;
mod http_acl;
mod inward_search;
mod mail;
mod mcp;
mod net_probe;
mod p2b_tools;
mod passkey;
pub mod policy;
mod native_bridge;
mod quick_access;
mod r6_offline;
mod security;
// 与 `crate::core::staging` 同名会遮蔽核心模块，文件仍保持 `commands/staging.rs`。
#[path = "staging.rs"]
mod staging_commands;
mod sync;
mod vault;
mod v6;

pub use ai_provider::*;
pub use backup::*;
pub use coding_shield::*;
pub use nhi::*;
pub use dialog::*;
pub use http_acl::*;
pub use import::*;
pub use inward_search::*;
pub use mail::*;
pub use mcp::*;
pub use net_probe::*;
pub use p2b_tools::*;
pub use passkey::*;
pub use policy::*;
pub use native_bridge::*;
pub use quick_access::*;
pub use r6_offline::*;
pub use security::*;
pub use staging_commands::*;
pub use sync::*;
pub use vault::*;
pub use v6::*;

// 显式固化 `otp_copy_receipt` 的 pub(crate) 重导出契约；glob 已带入同名项，
// 保留该行确保 `commands_ch02` 兼容路径始终存在。
#[allow(unused_imports)]
pub(crate) use security::otp_copy_receipt;

fn refresh_index(session: &mut VaultSession) -> Result<(), IpcError> {
    session
        .index
        .rebuild(&session.db)
        .map_err(|err| IpcError::storage(err.to_string()))
}

fn join_error(err: tauri::Error) -> IpcError {
    IpcError::new(
        IpcErrorCode::Internal,
        format!("后台 Argon2id 任务失败: {err}"),
    )
}

fn build_mutation_receipt(
    session: &VaultSession,
    domains: Vec<MutationDomain>,
    affected_entity_ids: Vec<String>,
    primary_entity_id: Option<String>,
) -> Result<MutationReceipt, IpcError> {
    Ok(MutationReceipt {
        revision: repo::next_mutation_revision(&session.db)?,
        domains,
        affected_entity_ids,
        primary_entity_id,
        summary: None,
    })
}

// `commit_slot` 是 core 层保留的无 pwd_hmac 兼容入口；命令层统一走
// `commit_slot_with_pwd_hmac`，此处保留函数指针引用避免 dead_code 噪声
// （core 层不在本工单写域内）。
const _: fn(
    &crate::core::storage::sqlcipher::SqlCipherDb,
    &crate::core::storage::cold::ColdStore,
    crate::runtime::PasteTransientSlot,
    &CommitPasteSlotRequest,
) -> Result<CommitPasteSlotResponse, IpcError> = crate::core::paste_compiler::commit_slot;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-status-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn locked_security_status_never_opens_database() {
        let dir = temp_dir("locked");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let status = security_status(&runtime).unwrap();
        assert!(status.locked);
        assert_eq!(status.schema_version, None);
        assert_eq!(status.sqlcipher_version, None);
        assert_eq!(status.cipher_integrity, None);
        assert!(!status.sqlcipher_wal);
        assert_eq!(status.envelope_status, EnvelopeStatus::IntegrityUnchecked);
        assert_eq!(status.outbound_connections, 0);
        assert_eq!(status.hot_store, "sqlcipher_single_source");
        assert!(
            !dir.join("vault.db").exists(),
            "锁态不得创建/打开数据库文件"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlocked_security_status_reports_live_sqlcipher_facts() {
        let dir = temp_dir("unlocked");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let status = security_status(&runtime).unwrap();
        assert!(!status.locked);
        assert_eq!(
            status.schema_version,
            Some(crate::core::storage::sqlcipher::LATEST_SCHEMA_VERSION)
        );
        assert!(status
            .sqlcipher_version
            .as_deref()
            .is_some_and(|version| !version.is_empty()));
        assert_eq!(status.cipher_integrity, Some(true));
        assert!(status.sqlcipher_wal);
        assert_eq!(status.envelope_status, EnvelopeStatus::Unlocked);
        assert_eq!(status.hot_store, "sqlcipher_single_source");
        assert_eq!(status.outbound_connections, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_test_envelope(dir: &std::path::Path, passphrase: &str) {
        use crate::core::crypto::MasterKey;
        use crate::core::storage::envelope::{self, ENVELOPE_FILE};
        use crate::ipc::Argon2Params;

        let envelope = envelope::forge_with_test_params(
            passphrase.as_bytes(),
            Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            &[],
            &MasterKey::from_bytes([51u8; 32]),
        )
        .unwrap();
        envelope.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();
    }

    #[test]
    fn locked_status_reports_envelope_metadata_without_opening_database() {
        let dir = temp_dir("envelope-locked");
        write_test_envelope(&dir, "status passphrase 1!");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let status = security_status(&runtime).unwrap();
        assert!(status.locked);
        assert_eq!(status.envelope_status, EnvelopeStatus::IntegrityUnchecked);
        assert_eq!(status.envelope_version, Some(1));
        assert!(status.argon2_params.is_some());
        assert_eq!(status.schema_version, None);
        assert_eq!(status.cipher_integrity, None);
        assert!(
            !dir.join("vault.db").exists(),
            "锁定态状态查询绝不能创建 vault.db"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlocked_status_reports_active_envelope_metadata() {
        let dir = temp_dir("envelope-unlocked");
        write_test_envelope(&dir, "status passphrase 2!");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, "status passphrase 2!").unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        let status = security_status(&runtime).unwrap();
        assert!(!status.locked);
        assert_eq!(status.envelope_status, EnvelopeStatus::Unlocked);
        assert_eq!(status.envelope_version, Some(1));
        assert_eq!(
            status.argon2_params,
            Some(crate::ipc::Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            })
        );
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_ssh_keygen_artifact_is_discarded_on_epoch_bump_or_lock() {
        let dir = temp_dir("ssh-late");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let epoch = runtime.session_epoch();
        let request = GenerateSshKeyRequest {
            algorithm: crate::core::entities::SshAlgorithm::Ed25519,
            display_name: "late-key".to_string(),
            comment: None,
            group_ids: Vec::new(),
            region_code: None,
            notes: None,
            create_entity: true,
        };

        // 代次已推进（等价于生成期间锁屏）：不得写冷块 / 实体。
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        let err = persist_generated_ssh_key(&runtime, epoch + 1, &request, generated).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        runtime
            .with_session(|session| {
                let entities: i64 = session
                    .db
                    .conn()
                    .query_row("SELECT COUNT(*) FROM entities;", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(entities, 0, "迟到密钥不得写入实体");
                Ok(())
            })
            .unwrap();
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            0,
            "迟到密钥不得写入冷块"
        );

        // 生成期间真实 lock()：旧 epoch 的持久化入口必须拒绝。
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        runtime.lock();
        let err = persist_generated_ssh_key(&runtime, epoch, &request, generated).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            0,
            "锁屏后不得落任何迟到冷块"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_keygen_persists_recoverable_private_key_and_entity() {
        let dir = temp_dir("ssh-persist");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let epoch = runtime.session_epoch();
        let request = GenerateSshKeyRequest {
            algorithm: crate::core::entities::SshAlgorithm::Ed25519,
            display_name: "primary-key".to_string(),
            comment: Some("phase2b".to_string()),
            group_ids: Vec::new(),
            region_code: None,
            notes: None,
            create_entity: true,
        };
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        let response = persist_generated_ssh_key(&runtime, epoch, &request, generated).unwrap();
        let entity = response.entity.expect("create_entity=true 必须落实体");
        match &entity.attributes {
            EntityAttributes::SshKey(key) => {
                assert_eq!(key.fingerprint, response.fingerprint);
                assert!(key.private_key_ref.is_some());
            }
            _ => panic!("实体类型必须是 ssh_key"),
        }
        let pem = runtime
            .with_session(|session| {
                session
                    .cold
                    .get(&response.private_key_ref.cold_blob_id)
                    .map_err(IpcError::storage)
            })
            .unwrap();
        assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            1,
            "只允许一个加密冷块落盘"
        );
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_keygen_guard_rejects_concurrent_generation() {
        let dir = temp_dir("ssh-guard");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let guard = runtime.acquire_ssh_keygen_guard().unwrap();
        let err = runtime.acquire_ssh_keygen_guard().err().unwrap();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
        drop(guard);
        assert!(runtime.acquire_ssh_keygen_guard().is_ok());
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod batch1_oauth_tests {
    use super::*;

    #[test]
    fn callback_requires_registered_redirect_and_matching_state() {
        let redirect = "http://127.0.0.1:43821/callback";
        let ok = "http://127.0.0.1:43821/callback?code=abc&state=deadbeef";
        assert_eq!(
            parse_oauth_callback(ok, redirect, "deadbeef").unwrap(),
            "abc"
        );
        assert!(parse_oauth_callback(ok, "http://127.0.0.1:9999/callback", "deadbeef").is_err());
        assert!(parse_oauth_callback(ok, redirect, "other-state").is_err());
        assert!(parse_oauth_callback(
            "http://127.0.0.1:43821/callback?state=deadbeef",
            redirect,
            "deadbeef"
        )
        .is_err());
        assert!(
            parse_oauth_callback(
                "http://127.0.0.1:43821/callback/?code=abc&state=deadbeef",
                redirect,
                "deadbeef"
            )
            .is_err(),
            "结尾斜杠差异必须精确拒绝"
        );
        assert!(
            parse_oauth_callback(
                "http://127.0.0.1:43821/callback?code=abc&state=deadbeef",
                "http://127.0.0.1:43821/callback/",
                "deadbeef"
            )
            .is_err(),
            "反向结尾斜杠差异同样必须拒绝"
        );
        assert!(parse_oauth_callback(
            "http://127.0.0.1:43821/callback?error=access_denied&state=deadbeef",
            redirect,
            "deadbeef"
        )
        .is_err());
    }

    #[test]
    fn remote_image_proxy_cannot_override_bound_channel_proxy() {
        assert_eq!(
            choose_remote_image_proxy(Some("proxy_a"), None).unwrap(),
            "proxy_a"
        );
        assert_eq!(
            choose_remote_image_proxy(Some("proxy_a"), Some("proxy_a")).unwrap(),
            "proxy_a"
        );
        let err = choose_remote_image_proxy(Some("proxy_a"), Some("proxy_b")).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert!(choose_remote_image_proxy(None, None).is_err());
        assert_eq!(
            choose_remote_image_proxy(None, Some("proxy_c")).unwrap(),
            "proxy_c"
        );
    }

    #[test]
    fn omitted_refresh_token_keeps_previous_value() {
        assert_eq!(
            merge_refresh_token(None, Some("old-refresh")),
            Some("old-refresh".to_string())
        );
        assert_eq!(
            merge_refresh_token(Some("new-refresh"), Some("old-refresh")),
            Some("new-refresh".to_string())
        );
        assert_eq!(merge_refresh_token(None, None), None);
    }

    #[test]
    fn authorize_url_contains_pkce_and_state() {
        let url = oauth_authorize_url(
            MailChannelProtocol::GmailOauth2,
            "client-id",
            "http://127.0.0.1:1/callback",
            "state-value",
            "challenge-value",
        );
        assert!(url.contains("code_challenge=challenge-value"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=state-value"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("mail.google.com"));
    }

    #[test]
    fn credential_bundle_v1_seals_and_rejects_cross_channel_aad() {
        use crate::core::crypto::{
            open_mail_credential_v1, seal_mail_credential_v1, MailCredentialKey,
        };
        let key = MailCredentialKey::from_bytes([7u8; 32]);
        let bundle = MailCredentialBundle {
            access_token: Some("access".to_string()),
            refresh_token: Some("refresh".to_string()),
            client_secret: Some("secret".to_string()),
            token_type: None,
            expires_at: None,
            scope: None,
            password: None,
            bearer_token: None,
        };
        let json = serde_json::to_vec(&bundle).unwrap();
        let sealed = seal_mail_credential_v1(
            &key,
            "mch_a",
            "gmail_oauth2",
            MAIL_CREDENTIAL_PURPOSE,
            &json,
        )
        .unwrap();
        let opened = open_mail_credential_v1(
            &key,
            "mch_a",
            "gmail_oauth2",
            MAIL_CREDENTIAL_PURPOSE,
            &sealed,
        )
        .unwrap();
        let decoded: MailCredentialBundle = serde_json::from_slice(&opened).unwrap();
        assert_eq!(decoded.refresh_token.as_deref(), Some("refresh"));
        assert!(open_mail_credential_v1(
            &key,
            "mch_b",
            "gmail_oauth2",
            MAIL_CREDENTIAL_PURPOSE,
            &sealed
        )
        .is_err());
        assert!(format!("{bundle:?}").contains("<redacted>"));
    }
}

#[cfg(test)]
mod p2b_fix_tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use rusqlite::params;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-p2bfix-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open_runtime(tag: &str) -> (PathBuf, VaultRuntime) {
        let dir = temp_dir(tag);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        (dir, runtime)
    }

    fn insert_email_entity(
        runtime: &VaultRuntime,
        entity_id: &str,
        attributes: &serde_json::Value,
    ) {
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, \
                         attributes_json, created_at, updated_at) \
                         VALUES (?1, 'email', 'p2bfix@example.com', 'normal', ?2, 1, 1);",
                        params![entity_id, attributes.to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();
    }

    fn insert_oauth_channel(
        runtime: &VaultRuntime,
        entity_id: &str,
        channel_id: &str,
        cred_version: u64,
    ) {
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, \
                         folder, last_uid, sync_status, cache_days, channel_version, \
                         cred_format_version, cred_version, reauth_required, oauth_client_id, \
                         oauth_redirect_uri, created_at, updated_at) \
                         VALUES (?1, ?2, 'gmail_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', 30, \
                         1, 1, ?3, 0, 'client-id', 'http://127.0.0.1:43821/callback', 1, 1);",
                        params![channel_id, entity_id, cred_version as i64],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();
    }

    fn token_outcome() -> bridge::OAuthTokenOutcome {
        bridge::OAuthTokenOutcome {
            access_token: Zeroizing::new("new-access".to_string()),
            refresh_token: Some(Zeroizing::new("new-refresh".to_string())),
            expires_in: Some(3600),
            token_type: Some("Bearer".to_string()),
            scope: None,
        }
    }

    fn old_bundle() -> MailCredentialBundle {
        MailCredentialBundle {
            access_token: Some("old-access".to_string()),
            refresh_token: Some("old-refresh".to_string()),
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            expires_at: None,
            scope: None,
            password: None,
            bearer_token: None,
        }
    }

    #[test]
    fn oauth_cold_write_failure_marks_reauth_under_attempted_version() {
        let (dir, runtime) = open_runtime("oauth-cold-fail");
        insert_email_entity(
            &runtime,
            "ent_p2b_oauth",
            &serde_json::json!({"kind": "email", "address": "oauth@example.com"}),
        );
        insert_oauth_channel(&runtime, "ent_p2b_oauth", "mch_p2b_oauth", 1);
        let record = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();

        std::fs::remove_dir_all(dir.join("cold")).unwrap();
        std::fs::write(dir.join("cold"), b"blocked-cold-dir").unwrap();
        let err = commit_oauth_refresh_result(
            &runtime,
            "mch_p2b_oauth",
            &record,
            &old_bundle(),
            &token_outcome(),
            1_000,
        )
        .unwrap_err();
        assert!(!err.message.is_empty());

        let after = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        assert!(after.reauth_required);
        assert_eq!(after.cred_version, record.cred_version);

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oauth_cas_conflict_never_marks_newer_credential() {
        let (dir, runtime) = open_runtime("oauth-cas-conflict");
        insert_email_entity(
            &runtime,
            "ent_p2b_oauth",
            &serde_json::json!({"kind": "email", "address": "oauth@example.com"}),
        );
        insert_oauth_channel(&runtime, "ent_p2b_oauth", "mch_p2b_oauth", 2);
        let mut stale = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        let current_version = stale.cred_version;
        stale.cred_version = current_version.saturating_sub(1);

        let err = commit_oauth_refresh_result(
            &runtime,
            "mch_p2b_oauth",
            &stale,
            &old_bundle(),
            &token_outcome(),
            1_000,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Conflict);

        let after = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        assert_eq!(after.cred_version, current_version);
        assert!(!after.reauth_required, "CAS 冲突时不得用陈旧版本误标新凭据");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reauth_mark_failure_is_merged_into_original_error() {
        let dir = temp_dir("oauth-mark-merge");
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[9u8; 32]).unwrap();
        db.initialize().unwrap();
        db.conn().execute("DROP TABLE mail_channels;", []).unwrap();
        let err = mark_oauth_reauth_on_failure(
            &db,
            "mch_p2b_oauth",
            1,
            IpcError::storage("原始冷块写入失败"),
        );
        assert!(err.message.contains("原始冷块写入失败"));
        assert!(err.message.contains("标记 reauth_required 失败"));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct ShredFixture {
        dir: PathBuf,
        file: PathBuf,
        root_id: String,
        receipt_id: String,
        old_blob_id: String,
        new_blob_id: String,
    }

    fn insert_shred_fixture(runtime: &VaultRuntime, tag: &str) -> ShredFixture {
        insert_shred_fixture_with_active_blob(runtime, tag, true)
    }

    fn insert_shred_fixture_with_active_blob(
        runtime: &VaultRuntime,
        tag: &str,
        active_secret_uses_new_blob: bool,
    ) -> ShredFixture {
        let dir = runtime.data_dir().to_path_buf();
        let root_dir = dir.join(format!("root-{tag}"));
        std::fs::create_dir_all(&root_dir).unwrap();
        let file = root_dir.join("secret.env");
        std::fs::write(&file, b"SECRET=old-value\n").unwrap();
        let old_bytes = b"SECRET=old-value\n";
        let root_path = root_dir.to_string_lossy().to_string();
        let file_path = file.to_string_lossy().to_string();

        let (old_blob_id, new_blob_id, root_id) = runtime
            .with_session(|session| {
                let old_blob = session
                    .cold
                    .put(old_bytes, Some("application/octet-stream"))
                    .map_err(IpcError::storage)?;
                let new_blob = session
                    .cold
                    .put(b"SECRET=new-value\n", Some("application/octet-stream"))
                    .map_err(IpcError::storage)?;
                let root =
                    repo::add_scan_whitelist_root(&session.db, &root_path, Some("p2bfix"), 1)?;
                let active_blob_id = if active_secret_uses_new_blob {
                    new_blob.blob_id.clone()
                } else {
                    old_blob.blob_id.clone()
                };
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, \
                         attributes_json, created_at, updated_at) \
                         VALUES ('ent_p2b_shred', 'email', 'shred@example.com', 'normal', ?1, 1, 1);",
                        params![serde_json::json!({
                            "kind": "email",
                            "address": "shred@example.com",
                            "totp_secret_ref": {
                                "kind": "totp_secret",
                                "cold_blob_id": active_blob_id
                            }
                        })
                        .to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO field_history (id, entity_id, field_path, old_value_ref_json, \
                         change_source, actor, changed_at) \
                         VALUES ('hist_p2b_shred', 'ent_p2b_shred', 'attributes.totp_secret_ref', \
                         ?1, 'manual_edit', 'human', 1);",
                        params![serde_json::json!({
                            "kind": "totp_secret",
                            "cold_blob_id": old_blob.blob_id
                        })
                        .to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                let file_sha256 = crypto::sha256_hex(old_bytes);
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, \
                         volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, \
                         cold_blob_id, status, created_at, updated_at, shredded_at, error_message) \
                         VALUES ('rcpt_p2b_shred', ?1, ?2, 1, 2, 3, ?3, 'ent_p2b_shred', ?4, \
                         'ready', 1, 1, NULL, NULL);",
                        params![root.id, file_path, file_sha256, old_blob.blob_id],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok((
                    old_blob.blob_id,
                    new_blob.blob_id,
                    root.id,
                ))
            })
            .unwrap();

        ShredFixture {
            dir,
            file,
            root_id,
            receipt_id: "rcpt_p2b_shred".to_string(),
            old_blob_id,
            new_blob_id,
        }
    }

    #[test]
    fn shred_rejects_receipt_when_active_secret_points_to_new_blob() {
        let (_dir, runtime) = open_runtime("shred-active-blob");
        let fixture = insert_shred_fixture(&runtime, "active");
        let disk_before = std::fs::read(&fixture.file).unwrap();
        let err = claim_shred_receipt_for_execution(&runtime, &fixture.receipt_id).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(std::fs::read(&fixture.file).unwrap(), disk_before);

        let receipt = runtime
            .with_session(|session| {
                repo::get_shred_receipt(&session.db, &fixture.receipt_id).map_err(IpcError::from)
            })
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::Ready);
        assert_eq!(receipt.cold_blob_id, fixture.old_blob_id);
        assert_ne!(receipt.cold_blob_id, fixture.new_blob_id);

        runtime.lock();
        let _ = std::fs::remove_dir_all(&fixture.dir);
        let _ = fixture.root_id;
    }

    #[test]
    fn orphaned_shredding_receipt_is_failed_on_reopen_and_not_reclaimed() {
        let (dir, runtime) = open_runtime("shred-orphan-runtime");
        let fixture = insert_shred_fixture(&runtime, "orphan");
        runtime
            .with_session(|session| {
                let claimed = repo::claim_shred_receipt(
                    &session.db,
                    &fixture.receipt_id,
                    &crypto::sha256_hex(b"SECRET=old-value\n"),
                    10,
                )?;
                assert_eq!(claimed, 1);
                Ok(())
            })
            .unwrap();
        runtime.lock();
        drop(runtime);

        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let reopened = VaultRuntime::open_dev(&dir, keys).unwrap();
        let receipt = reopened
            .with_session(|session| {
                repo::get_shred_receipt(&session.db, &fixture.receipt_id).map_err(IpcError::from)
            })
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::ShredFailed);
        assert_eq!(
            receipt.error_message.as_deref(),
            Some("SHRED_INTERRUPTED_BY_LOCK_OR_CRASH")
        );
        let reclaimed = reopened
            .with_session(|session| {
                repo::claim_shred_receipt(
                    &session.db,
                    &fixture.receipt_id,
                    &crypto::sha256_hex(b"SECRET=old-value\n"),
                    11,
                )
                .map_err(IpcError::from)
            })
            .unwrap();
        assert_eq!(reclaimed, 0, "shred_failed 回执不得自动重试");
        reopened.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_shred_finalize_fills_mutation_receipt_for_success_and_failure() {
        let (_dir, runtime) = open_runtime("shred-mutation-ok");
        let fixture = insert_shred_fixture_with_active_blob(&runtime, "mutation-ok", false);
        let (claimed, _root, epoch) =
            claim_shred_receipt_for_execution(&runtime, &fixture.receipt_id).unwrap();
        assert_eq!(claimed.entity_id, "ent_p2b_shred");
        let response = finalize_shred_execution(&runtime, &fixture.receipt_id, epoch, &Ok(()))
            .expect("finalize success");
        let mutation = response.mutation_receipt.expect("mutation receipt");
        assert!(mutation.revision >= 1);
        assert_eq!(mutation.primary_entity_id.as_deref(), Some("ent_p2b_shred"));
        assert_eq!(
            mutation.affected_entity_ids,
            vec!["ent_p2b_shred".to_string()]
        );
        for domain in [
            MutationDomain::ShredReceipts,
            MutationDomain::Entities,
            MutationDomain::Overview,
            MutationDomain::Graph,
        ] {
            assert!(mutation.domains.contains(&domain), "missing {domain:?}");
        }
        assert_eq!(response.receipt.status, ShredReceiptStatus::Shredded);
        let _ = std::fs::remove_dir_all(&fixture.dir);

        let (_fail_dir, fail_runtime) = open_runtime("shred-mutation-fail");
        let fail_fixture =
            insert_shred_fixture_with_active_blob(&fail_runtime, "mutation-fail", false);
        let (_claimed, _root, fail_epoch) =
            claim_shred_receipt_for_execution(&fail_runtime, &fail_fixture.receipt_id).unwrap();
        let failed = finalize_shred_execution(
            &fail_runtime,
            &fail_fixture.receipt_id,
            fail_epoch,
            &Err(IpcError::new(IpcErrorCode::Internal, "disk failure")),
        )
        .expect("finalize failure");
        let mutation = failed.mutation_receipt.expect("failure mutation receipt");
        assert_eq!(mutation.domains, vec![MutationDomain::ShredReceipts]);
        assert_eq!(
            mutation.affected_entity_ids,
            vec!["ent_p2b_shred".to_string()]
        );
        assert_eq!(mutation.primary_entity_id.as_deref(), Some("ent_p2b_shred"));
        assert_eq!(failed.receipt.status, ShredReceiptStatus::ShredFailed);
        let _ = std::fs::remove_dir_all(&fail_fixture.dir);
    }

    #[test]
    fn list_shred_receipts_surfaces_invalid_reason_for_stale_secret_reference() {
        let (_dir, runtime) = open_runtime("shred-list-invalid");
        let fixture = insert_shred_fixture(&runtime, "list-invalid");
        let receipts =
            list_shred_receipts_with_state(&runtime, ListShredReceiptsQuery { status: None })
                .expect("list shred receipts");
        let receipt = receipts
            .iter()
            .find(|receipt| receipt.id == fixture.receipt_id)
            .expect("fixture receipt");
        assert!(!receipt.recoverable_valid);
        assert!(
            receipt
                .invalid_reason
                .as_deref()
                .is_some_and(|reason| !reason.is_empty()),
            "invalid_reason 必须可展示"
        );
        let _ = std::fs::remove_dir_all(&fixture.dir);
    }

    #[test]
    fn commit_paste_slot_updates_browser_container_and_returns_receipt() {
        let (dir, runtime) = open_runtime("paste-command-receipt");
        let entity_id = runtime
            .with_session(|session| {
                let entity = repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: "Chrome Import".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: EntityAttributes::BrowserContainer(
                            BrowserContainerAttributes {
                                label: "Chrome Import".to_string(),
                                container_kind: Some(ContainerKind::ChromeProfile),
                                profile_hint: None,
                                fingerprint_hash: None,
                                group_id: None,
                                status: Some(ContainerStatus::Active),
                                session_state_ref: None,
                                cookie_ttl_summary: None,
                                notes: None,
                            },
                        ),
                        change_source: Some(ChangeSource::ManualEdit),
                        note: None,
                    },
                )?;
                Ok(entity.id)
            })
            .unwrap();
        let now_secs = crate::mail::parser::now_millis() / 1000;
        let raw = serde_json::json!({
            "cookies": [
                {
                    "name": "sid",
                    "value": "cookie-secret",
                    "domain": ".example.com",
                    "expires": now_secs as f64 + 30.0 * 86400.0
                },
                {
                    "name": "soon",
                    "value": "soon-secret",
                    "domain": ".example.com",
                    "expires": now_secs as f64 + 3600.0
                }
            ],
            "origins": []
        })
        .to_string();
        let (outcome, bytes) = paste_compiler::compile_request(&CompilePasteRequest {
            raw_text: raw,
            target_entity_id: Some(entity_id.clone()),
            target_group_id: None,
            now_secs: Some(now_secs),
        })
        .expect("compile paste");
        assert_eq!(
            outcome.format(),
            crate::ipc::PasteFormatKind::PlaywrightStorageState
        );
        runtime
            .put_paste_slot(
                "slot_cmd_paste".to_string(),
                paste_compiler::format_key(outcome.format()).to_string(),
                bytes.to_vec(),
                crate::mail::parser::now_millis(),
            )
            .unwrap();
        let response = commit_paste_slot_with_state(
            &runtime,
            CommitPasteSlotRequest {
                slot_id: "slot_cmd_paste".to_string(),
                target_entity_id: Some(entity_id.clone()),
                group_id: None,
                display_name: None,
                create_staging_proposal: false,
            },
        )
        .expect("commit paste slot");
        let updated = response.updated_entity.expect("updated entity");
        assert_eq!(updated.id, entity_id);
        let EntityAttributes::BrowserContainer(container) = &updated.attributes else {
            panic!("entity type changed");
        };
        assert!(container.session_state_ref.is_some());
        let summary = container
            .cookie_ttl_summary
            .as_ref()
            .expect("cookie ttl summary");
        assert_eq!(summary.cookie_count, 2);
        let receipt = response.receipt.expect("mutation receipt");
        assert!(receipt.revision >= 1);
        assert_eq!(
            receipt.primary_entity_id.as_deref(),
            Some(entity_id.as_str())
        );
        assert!(receipt.domains.contains(&MutationDomain::Entities));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
