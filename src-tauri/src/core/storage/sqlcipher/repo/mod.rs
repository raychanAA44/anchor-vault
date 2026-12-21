//! CH-02 SQLCipher 单真源仓储层。
//!
//! 约束：
//! * 所有用户输入一律经 `rusqlite::params!` / `params_from_iter` 绑定，禁止字符串拼接；
//! * 所有多步写入使用显式事务，异常整体回滚；
//! * 敏感原文只进入 `ColdStore`，关系表与 `field_history` 只保留掩码与冷块指针；
//! * `Locked` 态由 `VaultRuntime::with_session` 在进入本层前拦截，绝不触达 SQL。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Type;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::crypto::{self, hmac_sha256_hex};

pub use crate::core::crypto::PwdHmacKey;
use crate::password_pattern::{BACKFILL_META_KEY, HMAC_VERSION};
use crate::core::entities::{
    Actor, AppealLog, AppealLogType, AppealStatus, CardAttributes, CardBrand, ChangeSource,
    ColdBlobRef, CookieTtlSummary as EntityCookieTtlSummary, DraftStatus, Edge, EdgeMetadata,
    EdgeRelation, EmailAttributes, Entity, EntityAttributes, EntityType, FieldHistoryEntry,
    FormMode, Group, IdentityAttributes,
    IpSnapshot, IpSource, MailAttachment, MailChannel, MailChannelProtocol, MailChannelRecord,
    MailChannelSyncStatus, MailChannelTlsMode, MailEventClass, MailFrom, MailLinkStatus,
    MailMessage, MailOnlineStatus, MailProtocol, NetworkType, ProxyProtocol,
    RegistrationDraft, RiskPropagation, RiskStatus, RiskTier, ScanWhitelistRoot, SecretKind,
    SecretRef, ShredReceipt, ShredReceiptStatus, SubjectType, TempAsset, UsageAction, UsageContext,
    UsageEvent, UsageKind,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    BackfillPasswordHmacResponse, CommitRegistrationRequest, CommitRegistrationResponse,
    CookieTtlAlertItem, DeleteEdgeRequest, DeleteEdgeResponse,
    DeleteEntityRequest, DeleteEntityResponse, DeleteMailChannelRequest, DeleteMailChannelResponse,
    EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery, EntitySummary, FieldHistoryQuery,
    IpSnapshotQuery, IpcError, MailChannelView, MailHubSnapshot, MailMessageListItem,
    MailMessageQuery, MailSearchQuery, MarkMailReadRequest, OverviewSnapshot, Page, PageRequest,
    PreflightScoreRequest, RebindEdgeRequest, RebindEdgeResponse, RecordUsageEventRequest,
    RegistrationDraftQuery, RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse,
    RiskBuckets, RiskSummary, RollbackFieldRequest, RollbackFieldResponse,
    SaveRegistrationDraftRequest, SealSecretRequest, SoftDeleteMailRequest, SoftDeleteMailResponse,
    UpsertEdgeRequest, UpsertEntityRequest, UpsertGroupRequest, UpsertMailChannelRequest,
    UsageEventQuery,
};

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    ValidationFailed(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Storage(String),
}

impl From<RepoError> for IpcError {
    fn from(err: RepoError) -> Self {
        match err {
            RepoError::Db(db) => IpcError::storage(db.to_string()),
            RepoError::InvalidArgument(message) => IpcError::invalid_argument(message),
            RepoError::ValidationFailed(message) => IpcError::validation_failed(message),
            RepoError::NotFound(message) => IpcError::not_found(message),
            RepoError::Conflict(message) => IpcError::conflict(message),
            RepoError::Forbidden(message) => {
                IpcError::new(crate::ipc::IpcErrorCode::Forbidden, message)
            }
            RepoError::Storage(message) => IpcError::storage(message),
        }
    }
}

pub type RepoResult<T> = Result<T, RepoError>;

/// 邻接索引构建快照：`(edge_id, from, to)` 与 `(entity_id, group_id)`。
pub struct AdjacencySnapshot {
    pub edges: Vec<(String, String, String)>,
    pub groups: Vec<(String, String)>,
}

const DAY_MS: i64 = 86_400_000;
const RETENTION_MS: i64 = 30 * DAY_MS;
const PAGE_MAX: usize = 200;
const SENSITIVE_MASK: &str = "••••••";

pub mod ai_provider;
mod drafts_usage;
mod edges_groups;
mod entities;
mod helpers;
mod http_acl;
pub mod import_batches;
mod mail;
pub mod platform_policy;
mod shred_whitelist;
pub mod snapshots;
pub mod sync_peers;

pub use self::drafts_usage::*;
pub use self::edges_groups::*;
pub use self::entities::*;
pub use self::helpers::*;
pub use self::http_acl::*;
pub use self::mail::*;
pub use self::shred_whitelist::*;

#[cfg(test)]
#[path = "../repo_tests.rs"]
mod tests;
