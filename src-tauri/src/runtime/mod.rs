//! 应用运行时状态：数据目录、SQLCipher 单真源会话与内存邻接索引。
//!
//! Phase 1A 起彻底退役 V0.1「加密热存储 + 内存图谱」双轨：
//! * `Locked` 态不持有任何数据库/冷块句柄，也绝不开库；
//! * `Unlocked` 态持有 SQLCipher 连接、冷块存储与只读邻接索引；
//! * `lock()` 丢弃整个会话，`ColdStore` 的 `Drop` 负责清零冷块子密钥。
//!
//! Phase 1B 起启动态恒为 `Locked`：只有 `vault_unlock` / `vault_forge_master_key`
//! 成功后才装载会话。`vault.envelope` 仅包裹 32 字节 RootKey，口令轮换只重包裹
//! 同一 RootKey，绝不改写 `vault.db` 或冷块文件。

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::backup::{avbackup, capsule_export, snapshot};
use crate::core::clipboard;
use crate::core::crypto::{
    self, MailCredentialKey, PwdHmacKey, VaultMasterKeys, DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM, KEY_LEN, SALT_LEN,
};
use crate::core::entities::MailChannelProtocol;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{
    self, EnvelopeError, VaultEnvelope, VaultProcessLock, ENVELOPE_FILE,
};
#[cfg(any(debug_assertions, test))]
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    Argon2Params, CapsuleExcludedSensitiveCounts, CreateSnapshotRequest,
    CreateSnapshotResponse, EnvelopeFormatVersion, EnvelopeStatus, ExportAvBackupRequest,
    ExportAvBackupResponse, ExportOfflineCapsuleRequest, ExportOfflineCapsuleResponse,
    ExportPortableArchiveRequest, ExportPortableArchiveResponse, IpcError, ListSnapshotsResponse,
    LockVaultResult, PrepareRotationChallengeResponse, RecoveryPhraseChallenge,
    RecoverySlot, RestoreAvBackupRequest, RestoreAvBackupResponse, RollbackSnapshotRequest,
    RollbackSnapshotResponse, RunColdGcResponse, SecurityPrefs, SnapshotKind, SnapshotRecordDto,
    VaultEnvelopeInfo, VaultEnvelopeProbeResponse, VaultRotateMasterKeyRequest,
    VaultRotateMasterKeyResponse, VaultUnlockWithRecoveryRequest,
};
use crate::mail::bridge::ActiveBridge;

mod types;
mod session;
mod envelope_ops;
mod lock_bus;
mod recovery;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod p3a_tests;

pub use types::*;

pub struct VaultRuntime {
    data_dir: PathBuf,
    db_path: PathBuf,
    dev_mode: bool,
    state: Mutex<VaultSessionState>,
    security_prefs: Mutex<SecurityPrefs>,
    active_envelope: Mutex<Option<VaultEnvelope>>,
    session_secrets: Mutex<Option<SessionKeySnapshot>>,
    last_activity_ms: AtomicI64,
    last_otp_purge_ms: AtomicI64,
    envelope_io_lock: Arc<Mutex<()>>,
    session_epoch: AtomicU64,
    active_bridges: Mutex<Vec<Arc<ActiveBridge>>>,
    oauth_pending: Mutex<HashMap<String, OAuthPendingEntry>>,
    oauth_refresh_inflight: Arc<Mutex<HashMap<(String, u64), u64>>>,
    paste_slots: Mutex<HashMap<String, PasteTransientSlot>>,
    #[allow(dead_code)]
    ssh_keygen_busy: Arc<AtomicBool>,
    rotation_challenge: Mutex<Option<RotationChallengeState>>,
    last_audit_integrity: Mutex<Option<crate::core::audit_chain::AuditIntegrityAlertDto>>,
}
