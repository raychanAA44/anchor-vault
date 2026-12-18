//! 受控同步目录扫描、`.avdelta` 导出与确定性应用引擎。
//!
//! 安全边界：
//! * 同步目录不得位于金库 `data_dir` 内，且逐级拒绝符号链接/重解析点；
//! * 未信任 peer 的 delta 永不应用；
//! * 同事务内完成冲突提案入库、正常变更应用、pending 清理与游标推进；
//! * 邮件域表从不参与导出，默认 `exclude_mail_messages = true`。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::crypto::{self, PwdHmacKey, KEY_LEN};
use crate::core::entities::{
    Actor, ColdBlobRef, EdgeRelation, EntityAttributes, EntityType, RiskStatus,
};
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::repo::sync_peers as peer_repo;
use crate::core::storage::sqlcipher::repo::sync_peers::{PendingDeltaRow, SyncPeerRow};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    CreateStagingProposalRequest, IpcError, ListSyncPeersResponse, MutationDomain, MutationReceipt,
    StagingAction, StagingDiffSummary, StagingEntityItem, StagingPayload, StagingSource,
    SyncConfigDto, SyncConflictDetail, SyncConflictEntityIdsResponse, SyncConflictFieldDiff,
    SyncConflictKind, SyncDeltaExportResponse, SyncPeerDto, SyncScanApplyResponse,
    TrustSyncPeerRequest, UpdateSyncConfigRequest,
};

use super::delta::{
    self, BlobTransfer, DeltaOp, DeltaPayload, EdgeSnapshot, EntitySnapshot,
    DELTA_FORMAT_VERSION, GENESIS_HASH,
};
use super::identity::{
    self, DeviceIdentity, META_CONFIG_JSON, META_EXPORT_STATE_JSON, META_VERIFIED_HISTORY_JSON,
};
use super::webdav::{self, WebDavClient, WebDavCredentials};
use super::{
    blob_file_name, collect_cold_blob_ids, delta_file_name, ensure_sync_subdir, is_lower_hex_64,
    mask_json_for_history, parse_delta_file_name, read_file_checked_in, resolve_sync_root,
    status_is_archived, unflatten_json_fields, validate_device_id, validate_entity_id,
    write_file_atomic_checked_in, MAX_DELTA_BYTES, MAX_PEER_BYTES,
};

const META_WEBDAV_PASSWORD_ENC: &str = "sync_webdav_password_enc";

pub struct SyncEnvironment<'a> {
    pub db: &'a SqlCipherDb,
    pub cold: &'a ColdStore,
    pub pwd_hmac: &'a PwdHmacKey,
    pub sync_key: &'a [u8; KEY_LEN],
    pub vault_id: &'a str,
    pub data_dir: &'a Path,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerAnnouncement {
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportState {
    #[serde(default)]
    vault_id: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    last_hash: Option<String>,
    #[serde(default)]
    entities: BTreeMap<String, ExportBaseline>,
    #[serde(default)]
    edges: BTreeMap<String, ExportBaseline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportBaseline {
    version: u64,
    deleted: bool,
    snapshot: BTreeMap<String, Value>,
}

pub fn get_config(env: &SyncEnvironment<'_>) -> Result<SyncConfigDto, IpcError> {
    load_config(env)
}

pub fn update_config(
    env: &SyncEnvironment<'_>,
    request: UpdateSyncConfigRequest,
) -> Result<SyncConfigDto, IpcError> {
    let mut config = load_config(env)?;
    let _identity = identity::ensure_device_identity(env.db, env.cold)?;

    if let Some(name) = request.device_name.as_deref() {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 128 {
            return Err(IpcError::invalid_argument(
                "device_name 必须为 1..=128 个字符",
            ));
        }
        config.device_name = trimmed.to_string();
    }
    if let Some(exclude) = request.exclude_mail_messages.as_ref().copied() {
        config.exclude_mail_messages = exclude;
    }

    let mut folder_changed = false;
    if request.clear_sync_folder {
        folder_changed = config.sync_folder_path.is_some();
        config.sync_folder_path = None;
        config.enabled = false;
    } else if let Some(raw) = request.sync_folder_path.as_deref() {
        let canonical = resolve_sync_root(raw, env.data_dir, true)?;
        let canonical_text = canonical.to_string_lossy().to_string();
        folder_changed = config.sync_folder_path.as_deref() != Some(canonical_text.as_str());
        config.sync_folder_path = Some(canonical_text);
    }

    if let Some(enabled) = request.enabled.as_ref().copied() {
        if enabled && config.sync_folder_path.is_none() {
            return Err(IpcError::invalid_argument(
                "启用同步前必须选择同步目录",
            ));
        }
        config.enabled = enabled;
    }

    if let Some(raw_ep) = request.webdav_endpoint.as_deref() {
        let trimmed = raw_ep.trim();
        if trimmed.is_empty() {
            config.webdav_endpoint = None;
            config.webdav_enabled = false;
        } else {
            webdav::parse_webdav_endpoint(trimmed)?;
            config.webdav_endpoint = Some(trimmed.to_string());
        }
    }
    if let Some(raw_user) = request.webdav_username.as_deref() {
        let trimmed = raw_user.trim();
        if trimmed.is_empty() {
            config.webdav_username = None;
        } else if trimmed.chars().count() > 256
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.contains(':')
        {
            return Err(IpcError::invalid_argument("webdav_username 长度或字符非法"));
        } else {
            config.webdav_username = Some(trimmed.to_string());
        }
    }
    if let Some(raw_pin) = request.webdav_tls_pinned_sha256.as_deref() {
        let trimmed = raw_pin.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            config.webdav_tls_pinned_sha256 = None;
        } else if !is_lower_hex_64(&trimmed) {
            return Err(IpcError::invalid_argument(
                "webdav_tls_pinned_sha256 必须为 64 位小写 hex",
            ));
        } else {
            config.webdav_tls_pinned_sha256 = Some(trimmed);
        }
    }
    if request.clear_webdav_password {
        identity::delete_meta(env.db.conn(), META_WEBDAV_PASSWORD_ENC)?;
        config.webdav_has_password = false;
    } else if let Some(raw_password) = request.webdav_password.as_deref() {
        let password = Zeroizing::new(raw_password.to_owned());
        if password.is_empty() {
            identity::delete_meta(env.db.conn(), META_WEBDAV_PASSWORD_ENC)?;
            config.webdav_has_password = false;
        } else {
            let sealed = seal_webdav_password(env.sync_key, env.vault_id, &password)?;
            identity::upsert_meta(env.db.conn(), META_WEBDAV_PASSWORD_ENC, &sealed)?;
            config.webdav_has_password = true;
        }
    }
    if let Some(webdav_enabled) = request.webdav_enabled.as_ref().copied() {
        if webdav_enabled {
            let Some(ep) = config.webdav_endpoint.as_deref() else {
                return Err(IpcError::invalid_argument(
                    "启用 WebDAV 同步前必须配置合法的 HTTPS 端点",
                ));
            };
            webdav::parse_webdav_endpoint(ep)?;
        }
        config.webdav_enabled = webdav_enabled;
    }

    if folder_changed {
        identity::delete_meta(env.db.conn(), META_EXPORT_STATE_JSON)?;
        config.last_export_seq = 0;
        config.last_sync_at_ms = None;
    }

    persist_config(env.db.conn(), &config)?;
    if config.sync_folder_path.is_some() {
        publish_self_announcement(env, &config)?;
    }
    Ok(config)
}

pub fn list_peers(env: &SyncEnvironment<'_>) -> Result<ListSyncPeersResponse, IpcError> {
    let rows = peer_repo::list_peers(env.db)?;
    Ok(ListSyncPeersResponse {
        peers: rows.into_iter().map(peer_to_dto).collect(),
    })
}

pub fn trust_peer(
    env: &SyncEnvironment<'_>,
    request: TrustSyncPeerRequest,
) -> Result<SyncPeerDto, IpcError> {
    validate_device_id(&request.device_id)?;
    let row = peer_repo::trust_peer(
        env.db,
        &request.device_id,
        request.trusted,
        request.clear_fork_quarantine.unwrap_or(false),
        env.now_ms,
    )?;
    Ok(peer_to_dto(row))
}

pub fn list_conflict_entity_ids(
    env: &SyncEnvironment<'_>,
) -> Result<SyncConflictEntityIdsResponse, IpcError> {
    let mut stmt = env
        .db
        .conn()
        .prepare(
            "SELECT DISTINCT eid FROM (\
                 SELECT COALESCE(target_entity_id, \
                     json_extract(payload_json, '$.entity_items[0].target_entity_id')) AS eid \
                 FROM staging_proposals \
                 WHERE source = 'sync_conflict' AND status = 'pending'\
             ) WHERE eid IS NOT NULL ORDER BY eid ASC;",
        )
        .map_err(|err| IpcError::storage(format!("准备同步冲突查询失败: {err}")))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| IpcError::storage(format!("查询同步冲突失败: {err}")))?;
    let entity_ids = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| IpcError::storage(format!("读取同步冲突失败: {err}")))?;
    Ok(SyncConflictEntityIdsResponse { entity_ids })
}

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

fn default_config(identity: &DeviceIdentity) -> SyncConfigDto {
    SyncConfigDto {
        enabled: false,
        sync_folder_path: None,
        device_id: identity.device_id.clone(),
        device_name: "Anchor Vault Device".to_string(),
        device_public_key_b64: identity.public_key_b64.clone(),
        exclude_mail_messages: true,
        last_export_seq: 0,
        last_sync_at_ms: None,
        webdav_enabled: false,
        webdav_endpoint: None,
        webdav_username: None,
        webdav_has_password: false,
        webdav_tls_pinned_sha256: None,
    }
}

fn load_config(env: &SyncEnvironment<'_>) -> Result<SyncConfigDto, IpcError> {
    let identity = identity::ensure_device_identity(env.db, env.cold)?;
    let mut config = match identity::read_meta(env.db.conn(), META_CONFIG_JSON)? {
        Some(raw) => serde_json::from_str::<SyncConfigDto>(&raw)
            .map_err(|err| IpcError::storage(format!("同步配置 JSON 损坏: {err}")))?,
        None => default_config(&identity),
    };
    let mut dirty = false;
    if config.device_id != identity.device_id {
        config.device_id = identity.device_id.clone();
        dirty = true;
    }
    if config.device_public_key_b64 != identity.public_key_b64 {
        config.device_public_key_b64 = identity.public_key_b64.clone();
        dirty = true;
    }
    if config.device_name.trim().is_empty() {
        config.device_name = "Anchor Vault Device".to_string();
        dirty = true;
    }
    let has_enc_password = identity::read_meta(env.db.conn(), META_WEBDAV_PASSWORD_ENC)?
        .is_some_and(|v| !v.trim().is_empty());
    if config.webdav_has_password != has_enc_password {
        config.webdav_has_password = has_enc_password;
        dirty = true;
    }
    if dirty {
        persist_config(env.db.conn(), &config)?;
    }
    Ok(config)
}

fn seal_webdav_password(
    sync_key: &[u8; KEY_LEN],
    vault_id: &str,
    plaintext: &str,
) -> Result<String, IpcError> {
    let nonce = crypto::random_bytes::<24>()
        .map_err(|err| IpcError::storage(format!("生成 WebDAV 凭据随机数失败: {err}")))?;
    let cipher = XChaCha20Poly1305::new_from_slice(sync_key)
        .map_err(|_| IpcError::storage("初始化 WebDAV 凭据加密器失败"))?;
    let aad = format!("anchor-vault:webdav-cred:v1:{vault_id}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| IpcError::storage("加密 WebDAV 凭据失败"))?;
    let mut combined = Vec::with_capacity(24 + ciphertext.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ciphertext);
    Ok(crate::core::storage::envelope::base64_encode(&combined))
}

fn open_webdav_password(
    sync_key: &[u8; KEY_LEN],
    vault_id: &str,
    encoded: &str,
) -> Result<Zeroizing<String>, IpcError> {
    let raw = crate::core::storage::envelope::base64_decode(encoded)
        .map_err(|err| IpcError::storage(format!("解码 WebDAV 密文凭据失败: {err}")))?;
    if raw.len() <= 24 + 16 {
        return Err(IpcError::storage("WebDAV 密文凭据长度非法"));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(sync_key)
        .map_err(|_| IpcError::storage("初始化 WebDAV 凭据解密器失败"))?;
    let aad = format!("anchor-vault:webdav-cred:v1:{vault_id}");
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&raw[..24]),
                Payload {
                    msg: &raw[24..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| IpcError::storage("解密 WebDAV 凭据失败（密钥或 vault_id 不匹配）"))?,
    );
    let text = String::from_utf8(plaintext.to_vec())
        .map_err(|_| IpcError::storage("WebDAV 凭据非合法 UTF-8"))?;
    Ok(Zeroizing::new(text))
}

fn build_webdav_client_if_enabled(
    env: &SyncEnvironment<'_>,
    config: &SyncConfigDto,
) -> Result<Option<WebDavClient>, IpcError> {
    if !config.webdav_enabled {
        return Ok(None);
    }
    let Some(endpoint) = config.webdav_endpoint.as_deref() else {
        return Err(IpcError::validation_failed(
            "WebDAV 已启用但未配置端点 URL",
        ));
    };
    let credentials = match (
        config.webdav_username.as_deref(),
        identity::read_meta(env.db.conn(), META_WEBDAV_PASSWORD_ENC)?,
    ) {
        (Some(username), Some(enc)) => {
            let password = open_webdav_password(env.sync_key, env.vault_id, &enc)?;
            Some(WebDavCredentials {
                username: username.to_string(),
                password: password.as_str().to_string(),
            })
        }
        (Some(username), None) => Some(WebDavCredentials {
            username: username.to_string(),
            password: String::new(),
        }),
        _ => None,
    };
    let client = WebDavClient::new(
        endpoint,
        credentials,
        config.webdav_tls_pinned_sha256.clone(),
    )?;
    Ok(Some(client))
}

fn pull_from_webdav(
    client: &WebDavClient,
    identity: &DeviceIdentity,
    root: &Path,
) -> Result<(), IpcError> {
    client.ensure_collections()?;
    let peers_dir = ensure_sync_subdir(root, "peers")?;
    let blobs_dir = ensure_sync_subdir(root, "blobs")?;
    let deltas_dir = ensure_sync_subdir(root, "deltas")?;

    let self_peer_file = format!("{}.peer.json", identity.device_id);
    for file_name in client.list_collection("peers")? {
        if file_name == self_peer_file {
            continue;
        }
        if let Some(bytes) = client.get_file(&format!("peers/{file_name}"))? {
            write_file_atomic_checked_in(root, &peers_dir.join(&file_name), &bytes)?;
        }
    }
    for file_name in client.list_collection("blobs")? {
        let local_path = blobs_dir.join(&file_name);
        if local_path.exists() {
            continue;
        }
        if let Some(bytes) = client.get_file(&format!("blobs/{file_name}"))? {
            write_file_atomic_checked_in(root, &local_path, &bytes)?;
        }
    }
    for file_name in client.list_collection("deltas")? {
        let local_path = deltas_dir.join(&file_name);
        if local_path.exists() {
            continue;
        }
        if let Some(bytes) = client.get_file(&format!("deltas/{file_name}"))? {
            write_file_atomic_checked_in(root, &local_path, &bytes)?;
        }
    }
    Ok(())
}

fn persist_config(conn: &Connection, config: &SyncConfigDto) -> Result<(), IpcError> {
    let encoded = serde_json::to_string(config)
        .map_err(|err| IpcError::storage(format!("序列化同步配置失败: {err}")))?;
    identity::upsert_meta(conn, META_CONFIG_JSON, &encoded)
}

fn publish_self_announcement(
    env: &SyncEnvironment<'_>,
    config: &SyncConfigDto,
) -> Result<(), IpcError> {
    let Some(raw) = config.sync_folder_path.as_deref() else {
        return Ok(());
    };
    let identity = identity::ensure_device_identity(env.db, env.cold)?;
    let root = resolve_sync_root(raw, env.data_dir, true)?;
    let peers_dir = ensure_sync_subdir(&root, "peers")?;
    let announcement = PeerAnnouncement {
        device_id: identity.device_id.clone(),
        device_name: config.device_name.clone(),
        public_key_b64: identity.public_key_b64.clone(),
        updated_at: env.now_ms,
    };
    let file_name = format!("{}.peer.json", identity.device_id);
    super::validate_flat_file_name(&file_name)?;
    let bytes = serde_json::to_vec(&announcement)
        .map_err(|err| IpcError::storage(format!("序列化 peer 公告失败: {err}")))?;
    write_file_atomic_checked_in(&root, &peers_dir.join(file_name), &bytes)
}

// ---------------------------------------------------------------------------
// 导出
// ---------------------------------------------------------------------------

/// RD-R5.5-04 三段式导出快照（阶段 1 产物，全部 owned，可移入 `spawn_blocking`）。
pub(crate) struct PreparedExport {
    skipped: bool,
    config: SyncConfigDto,
    state: ExportState,
    root: PathBuf,
    deltas_dir: PathBuf,
    blobs_dir: PathBuf,
    file_name: Option<String>,
    delta_bytes: Vec<u8>,
    /// `(blob_file_name, ciphertext_sha256, sealed_bytes)`
    sealed_blobs: Vec<(String, String, Vec<u8>)>,
    peer_file_name: String,
    client: Option<WebDavClient>,
    seq_no: u64,
    delta_hash: Option<String>,
    op_count: u64,
    blob_count: u64,
}

/// 导出阶段 1（须在会话锁内调用）：加载配置/身份/基线、计算 ops、加密冷块并
/// 构建签名信封，产出 owned 快照。无变更时产出 `skipped` 快照（不建 WebDAV 客户端）。
pub(crate) fn prepare_export_delta(
    env: &SyncEnvironment<'_>,
) -> Result<PreparedExport, IpcError> {
    let mut config = load_config(env)?;
    let identity = identity::ensure_device_identity(env.db, env.cold)?;
    if !config.enabled {
        return Err(IpcError::validation_failed("同步未启用"));
    }
    let Some(raw_folder) = config.sync_folder_path.as_deref() else {
        return Err(IpcError::validation_failed("同步目录未配置"));
    };
    let root = resolve_sync_root(raw_folder, env.data_dir, true)?;
    let deltas_dir = ensure_sync_subdir(&root, "deltas")?;
    let blobs_dir = ensure_sync_subdir(&root, "blobs")?;
    publish_self_announcement(env, &config)?;

    let mut state = load_export_state(env.db.conn(), env.vault_id, &identity.device_id)?;
    if config.last_export_seq > 0 && state.last_seq == 0 {
        return Err(IpcError::storage(
            "导出基线缺失但 last_export_seq 非零，拒绝制造序号分叉",
        ));
    }
    if state.last_seq > 0 && state.last_hash.is_none() {
        return Err(IpcError::storage("导出基线缺少上一包哈希"));
    }

    let entities = load_all_entities(env.db)?;
    let edges = load_all_edges(env.db)?;
    let mut ops: Vec<DeltaOp> = Vec::new();
    let mut next_entities = state.entities.clone();
    let mut next_edges = state.edges.clone();
    let now_ms = env.now_ms;

    let mut entity_ids: BTreeSet<String> = entities.keys().cloned().collect();
    entity_ids.extend(state.entities.keys().cloned());
    for entity_id in entity_ids {
        match entities.get(&entity_id) {
            Some((snapshot, version)) => {
                let fields = snapshot.fields();
                let baseline = state.entities.get(&entity_id);
                let deleted = status_is_archived(&snapshot.status);
                if deleted {
                    if baseline.is_some_and(|base| !base.deleted) {
                        ops.push(DeltaOp::EntityTombstone {
                            entity_id: entity_id.clone(),
                            entity_type: snapshot.entity_type.clone(),
                            display_name: snapshot.display_name.clone(),
                            base_version: baseline.map(|base| base.version).unwrap_or(0),
                            remote_updated_at: snapshot.updated_at,
                            base_fields: baseline
                                .map(|base| base.snapshot.clone())
                                .unwrap_or_default(),
                        });
                    }
                    next_entities.insert(
                        entity_id,
                        ExportBaseline {
                            version: *version,
                            deleted: true,
                            snapshot: fields,
                        },
                    );
                } else {
                    let changed_fields = changed_fields(
                        baseline.map(|base| &base.snapshot),
                        &fields,
                    );
                    if !changed_fields.is_empty() {
                        ops.push(DeltaOp::EntityUpsert {
                            snapshot: snapshot.clone(),
                            base_version: baseline.map(|base| base.version).unwrap_or(0),
                            remote_updated_at: snapshot.updated_at,
                            base_fields: baseline
                                .map(|base| base.snapshot.clone())
                                .unwrap_or_default(),
                            changed_fields,
                        });
                    }
                    next_entities.insert(
                        entity_id,
                        ExportBaseline {
                            version: *version,
                            deleted: false,
                            snapshot: fields,
                        },
                    );
                }
            }
            None => {
                if let Some(baseline) = state.entities.get(&entity_id) {
                    if !baseline.deleted {
                        ops.push(DeltaOp::EntityTombstone {
                            entity_id: entity_id.clone(),
                            entity_type: baseline
                                .snapshot
                                .get("entity_type")
                                .and_then(Value::as_str)
                                .unwrap_or("email")
                                .to_string(),
                            display_name: baseline
                                .snapshot
                                .get("display_name")
                                .and_then(Value::as_str)
                                .unwrap_or(&entity_id)
                                .to_string(),
                            base_version: baseline.version,
                            remote_updated_at: now_ms,
                            base_fields: baseline.snapshot.clone(),
                        });
                    }
                    next_entities.insert(
                        entity_id,
                        ExportBaseline {
                            deleted: true,
                            ..baseline.clone()
                        },
                    );
                }
            }
        }
    }

    let mut edge_ids: BTreeSet<String> = edges.keys().cloned().collect();
    edge_ids.extend(state.edges.keys().cloned());
    for edge_id in edge_ids {
        match edges.get(&edge_id) {
            Some((snapshot, version)) => {
                let fields = snapshot.fields();
                let baseline = state.edges.get(&edge_id);
                let changed = changed_fields(baseline.map(|base| &base.snapshot), &fields);
                if !changed.is_empty() {
                    ops.push(DeltaOp::EdgeUpsert {
                        snapshot: snapshot.clone(),
                        base_version: baseline.map(|base| base.version).unwrap_or(0),
                        remote_updated_at: now_ms,
                        base_fields: baseline
                            .map(|base| base.snapshot.clone())
                            .unwrap_or_default(),
                        changed_fields: changed,
                    });
                }
                next_edges.insert(
                    edge_id,
                    ExportBaseline {
                        version: *version,
                        deleted: false,
                        snapshot: fields,
                    },
                );
            }
            None => {
                if let Some(baseline) = state.edges.get(&edge_id) {
                    if !baseline.deleted {
                        ops.push(DeltaOp::EdgeDelete {
                            edge_id: edge_id.clone(),
                            base_version: baseline.version,
                            remote_updated_at: now_ms,
                            base_fields: baseline.snapshot.clone(),
                        });
                    }
                    next_edges.insert(
                        edge_id,
                        ExportBaseline {
                            deleted: true,
                            ..baseline.clone()
                        },
                    );
                }
            }
        }
    }

    if ops.is_empty() {
        config.last_sync_at_ms = Some(now_ms);
        let exported_seq = state.last_seq;
        return Ok(PreparedExport {
            skipped: true,
            config,
            state,
            root,
            deltas_dir,
            blobs_dir,
            file_name: None,
            delta_bytes: Vec::new(),
            sealed_blobs: Vec::new(),
            peer_file_name: format!("{}.peer.json", identity.device_id),
            client: None,
            seq_no: exported_seq,
            delta_hash: None,
            op_count: 0,
            blob_count: 0,
        });
    }

    let blob_ids = collect_export_blob_ids(&ops);
    let mut transfers = Vec::new();
    let mut sealed_blobs: Vec<(String, String, Vec<u8>)> = Vec::new();
    for blob_id in blob_ids {
        let plaintext = env
            .cold
            .get(&blob_id)
            .map_err(|err| IpcError::storage(format!("读取待同步冷块失败: {err}")))?;
        let (ciphertext_sha256, bytes) = delta::seal_blob(env.sync_key, &blob_id, &plaintext)?;
        let blob_name = blob_file_name(&ciphertext_sha256)?;
        sealed_blobs.push((blob_name, ciphertext_sha256.clone(), bytes));
        transfers.push(BlobTransfer {
            blob_id,
            ciphertext_sha256,
        });
    }

    let seq_no = state.last_seq.saturating_add(1);
    let prev_hash = if seq_no == 1 {
        GENESIS_HASH.to_string()
    } else {
        state
            .last_hash
            .clone()
            .ok_or_else(|| IpcError::storage("导出哈希链缺少上一包哈希"))?
    };
    let payload = DeltaPayload {
        format_version: DELTA_FORMAT_VERSION,
        vault_id: env.vault_id.to_string(),
        device_id: identity.device_id.clone(),
        device_name: config.device_name.clone(),
        seq_no,
        created_at: now_ms,
        ops: ops.clone(),
        blobs: transfers.clone(),
    };
    let envelope = delta::build_delta_envelope(
        env.sync_key,
        seq_no,
        &prev_hash,
        now_ms,
        &payload,
        &identity,
    )?;
    let file_name = delta_file_name(&identity.device_id, seq_no)?;
    let bytes = serde_json::to_vec(&envelope)
        .map_err(|err| IpcError::storage(format!("序列化 delta 失败: {err}")))?;
    // WebDAV 客户端在阶段 1 锁内构造（纯 CPU + 凭据解密，无网络），随快照移入阶段 2。
    let peer_file_name = format!("{}.peer.json", identity.device_id);
    let client = build_webdav_client_if_enabled(env, &config)?;
    let delta_hash = envelope.delta_hash.clone();
    let op_count = ops.len() as u64;
    let blob_count = transfers.len() as u64;

    state.vault_id = env.vault_id.to_string();
    state.device_id = identity.device_id.clone();
    state.last_seq = seq_no;
    state.last_hash = Some(delta_hash.clone());
    state.entities = next_entities;
    state.edges = next_edges;
    config.last_export_seq = seq_no;
    config.last_sync_at_ms = Some(now_ms);

    Ok(PreparedExport {
        skipped: false,
        config,
        state,
        root,
        deltas_dir,
        blobs_dir,
        file_name: Some(file_name),
        delta_bytes: bytes,
        sealed_blobs,
        peer_file_name,
        client,
        seq_no,
        delta_hash: Some(delta_hash),
        op_count,
        blob_count,
    })
}

/// 导出阶段 2（锁外执行）：先将 blob/delta 密文原子写入本地同步目录，
/// 再（启用时）锁外推送 WebDAV：先 peer/blob 后 delta。失败不提交任何 DB 状态，
/// 可安全重试（同 seq 文件名幂等覆盖）。
pub(crate) fn execute_export_upload(prep: &PreparedExport) -> Result<(), IpcError> {
    if prep.skipped {
        return Ok(());
    }
    for (_blob_name, ciphertext_sha256, bytes) in &prep.sealed_blobs {
        delta::write_blob_ciphertext(&prep.blobs_dir, ciphertext_sha256, bytes)?;
    }
    if let Some(file_name) = &prep.file_name {
        write_file_atomic_checked_in(
            &prep.root,
            &prep.deltas_dir.join(file_name),
            &prep.delta_bytes,
        )?;
    }
    if let Some(client) = &prep.client {
        client.ensure_collections()?;
        let peer_path = ensure_sync_subdir(&prep.root, "peers")?.join(&prep.peer_file_name);
        let peer_bytes = read_file_checked_in(&prep.root, &peer_path, MAX_PEER_BYTES)?;
        client.put_file(&format!("peers/{}", prep.peer_file_name), &peer_bytes)?;
        for (blob_name, _sha, blob_bytes) in &prep.sealed_blobs {
            client.put_file(&format!("blobs/{blob_name}"), blob_bytes)?;
        }
        if let Some(file_name) = &prep.file_name {
            client.put_file(&format!("deltas/{file_name}"), &prep.delta_bytes)?;
        }
    }
    Ok(())
}

/// 导出阶段 3（须在会话锁内且 epoch 已核验后调用）：单事务提交导出基线与配置。
pub(crate) fn commit_export_delta(
    env: &SyncEnvironment<'_>,
    prep: &PreparedExport,
) -> Result<SyncDeltaExportResponse, IpcError> {
    if prep.skipped {
        persist_config(env.db.conn(), &prep.config)?;
        return Ok(SyncDeltaExportResponse {
            exported_seq: prep.seq_no,
            delta_file_name: None,
            delta_hash: None,
            op_count: 0,
            blob_count: 0,
            skipped_no_changes: true,
        });
    }

    let tx = env
        .db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("导出状态事务开启失败: {err}")))?;
    persist_export_state(&tx, &prep.state)?;
    persist_config(&tx, &prep.config)?;
    tx.commit()
        .map_err(|err| IpcError::storage(format!("导出状态提交失败: {err}")))?;

    Ok(SyncDeltaExportResponse {
        exported_seq: prep.seq_no,
        delta_file_name: prep.file_name.clone(),
        delta_hash: prep.delta_hash.clone(),
        op_count: prep.op_count,
        blob_count: prep.blob_count,
        skipped_no_changes: false,
    })
}

/// 同步薄壳：严格按阶段 1 → 2 → 3 顺序组合，供既有同步单测与本地路径复用。
#[allow(dead_code)]
pub fn export_delta(env: &SyncEnvironment<'_>) -> Result<SyncDeltaExportResponse, IpcError> {
    let prep = prepare_export_delta(env)?;
    execute_export_upload(&prep)?;
    commit_export_delta(env, &prep)
}

fn collect_export_blob_ids(ops: &[DeltaOp]) -> BTreeSet<String> {
    let mut blob_ids = BTreeSet::new();
    for op in ops {
        if let DeltaOp::EntityUpsert { snapshot, .. } = op {
            collect_cold_blob_ids(&snapshot.attributes, &mut blob_ids);
        }
    }
    blob_ids
}

fn changed_fields(
    baseline: Option<&BTreeMap<String, Value>>,
    current: &BTreeMap<String, Value>,
) -> Vec<String> {
    let mut keys: BTreeSet<&String> = current.keys().collect();
    if let Some(baseline) = baseline {
        keys.extend(baseline.keys());
    }
    keys.into_iter()
        .filter(|key| baseline.and_then(|base| base.get(*key)) != current.get(*key))
        .cloned()
        .collect()
}

fn load_export_state(
    conn: &Connection,
    vault_id: &str,
    device_id: &str,
) -> Result<ExportState, IpcError> {
    let Some(raw) = identity::read_meta(conn, META_EXPORT_STATE_JSON)? else {
        return Ok(ExportState {
            vault_id: vault_id.to_string(),
            device_id: device_id.to_string(),
            ..ExportState::default()
        });
    };
    let state: ExportState = serde_json::from_str(&raw)
        .map_err(|err| IpcError::storage(format!("导出基线 JSON 损坏: {err}")))?;
    if state.vault_id != vault_id || state.device_id != device_id {
        return Ok(ExportState {
            vault_id: vault_id.to_string(),
            device_id: device_id.to_string(),
            ..ExportState::default()
        });
    }
    Ok(state)
}

fn persist_export_state(conn: &Connection, state: &ExportState) -> Result<(), IpcError> {
    let encoded = serde_json::to_string(state)
        .map_err(|err| IpcError::storage(format!("序列化导出基线失败: {err}")))?;
    identity::upsert_meta(conn, META_EXPORT_STATE_JSON, &encoded)
}

// ---------------------------------------------------------------------------
// 扫描与应用
// ---------------------------------------------------------------------------

/// RD-R5.5-04 三段式拉取快照（阶段 1 产物，全部 owned）。
pub(crate) struct PreparedPull {
    enabled: bool,
    config: SyncConfigDto,
    identity: DeviceIdentity,
    root: PathBuf,
    client: Option<WebDavClient>,
}

/// 拉取阶段 1（须在会话锁内调用）：加载配置/身份、解析同步根并在锁内构建客户端。
/// 未启用或未配置目录时产出 `enabled: false` 快照，阶段 2/3 直接空响应。
pub(crate) fn prepare_pull(
    env: &SyncEnvironment<'_>,
) -> Result<PreparedPull, IpcError> {
    let config = load_config(env)?;
    let identity = identity::ensure_device_identity(env.db, env.cold)?;
    if !config.enabled {
        return Ok(PreparedPull {
            enabled: false,
            config,
            identity,
            root: PathBuf::new(),
            client: None,
        });
    }
    let Some(raw_folder) = config.sync_folder_path.as_deref() else {
        return Ok(PreparedPull {
            enabled: false,
            config,
            identity,
            root: PathBuf::new(),
            client: None,
        });
    };
    let root = resolve_sync_root(raw_folder, env.data_dir, false)?;
    ensure_sync_subdir(&root, "peers")?;
    ensure_sync_subdir(&root, "deltas")?;
    ensure_sync_subdir(&root, "blobs")?;
    let client = build_webdav_client_if_enabled(env, &config)?;
    Ok(PreparedPull {
        enabled: true,
        config,
        identity,
        root,
        client,
    })
}

/// 拉取阶段 2（锁外执行）：密文分片原子落入本地同步缓存。期间锁屏中止时
/// 已落盘分片可由下次解锁扫描幂等消费，零半写污染。
pub(crate) fn execute_pull(prep: &PreparedPull) -> Result<(), IpcError> {
    if let Some(client) = &prep.client {
        pull_from_webdav(client, &prep.identity, &prep.root)?;
    }
    Ok(())
}

/// 拉取阶段 3（须在会话锁内且 epoch 已核验后调用）：扫描对端公告并逐 peer 应用增量，
/// 最后回写 `last_sync_at_ms`。
pub(crate) fn commit_pull(
    env: &SyncEnvironment<'_>,
    prep: &PreparedPull,
) -> Result<SyncScanApplyResponse, IpcError> {
    if !prep.enabled {
        return Ok(SyncScanApplyResponse::default());
    }
    let mut config = prep.config.clone();
    let identity = &prep.identity;
    let root = &prep.root;
    let mut response = SyncScanApplyResponse::default();

    scan_peer_announcements(env, &identity, &root, &mut response)?;

    let peers = peer_repo::list_peers(env.db)?;
    let mut affected_entity_ids = Vec::new();
    for peer in peers {
        if peer.device_id == identity.device_id {
            continue;
        }
        if !peer.trusted || peer.fork_quarantined {
            continue;
        }
        process_peer_deltas(
            env,
            &identity,
            &root,
            &peer,
            &mut response,
            &mut affected_entity_ids,
        )?;
    }

    if response.applied_ops > 0 || response.conflicts_staged > 0 {
        let mut deduped = Vec::new();
        let mut seen = HashSet::new();
        for entity_id in affected_entity_ids {
            if seen.insert(entity_id.clone()) {
                deduped.push(entity_id);
            }
        }
        let mut domains = Vec::new();
        if response.applied_ops > 0 {
            domains.push(MutationDomain::Entities);
            domains.push(MutationDomain::Overview);
            domains.push(MutationDomain::Graph);
            domains.push(MutationDomain::Risk);
        }
        if response.conflicts_staged > 0 {
            domains.push(MutationDomain::Staging);
        }
        let revision = repo::next_mutation_revision_in_conn(env.db.conn())?;
        let primary_entity_id = (deduped.len() == 1).then(|| deduped[0].clone());
        response.mutation_receipt = Some(MutationReceipt {
            revision,
            domains,
            affected_entity_ids: deduped,
            primary_entity_id,
            summary: Some(format!(
                "增量同步：应用 {} 批 / {} 条，冲突入闸 {} 条",
                response.applied_deltas, response.applied_ops, response.conflicts_staged
            )),
        });
    }

    config.last_sync_at_ms = Some(env.now_ms);
    persist_config(env.db.conn(), &config)?;
    Ok(response)
}

/// 同步薄壳：严格按阶段 1 → 2 → 3 顺序组合，供既有同步单测与本地路径复用。
#[allow(dead_code)]
pub fn scan_and_apply(env: &SyncEnvironment<'_>) -> Result<SyncScanApplyResponse, IpcError> {
    let prep = prepare_pull(env)?;
    execute_pull(&prep)?;
    commit_pull(env, &prep)
}

fn scan_peer_announcements(
    env: &SyncEnvironment<'_>,
    identity: &DeviceIdentity,
    root: &Path,
    response: &mut SyncScanApplyResponse,
) -> Result<(), IpcError> {
    let peers_dir = ensure_sync_subdir(root, "peers")?;
    let mut announcements = Vec::new();
    for entry in fs::read_dir(&peers_dir)
        .map_err(|err| IpcError::storage(format!("读取 peers 目录失败: {err}")))?
    {
        let entry = entry.map_err(|err| IpcError::storage(format!("遍历 peers 失败: {err}")))?;
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if super::metadata_is_reparse(&path, &metadata) || !metadata.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(device_id) = file_name.strip_suffix(".peer.json") else {
            continue;
        };
        if device_id == identity.device_id {
            continue;
        }
        if validate_device_id(device_id).is_err() {
            continue;
        }
        let Ok(bytes) = read_file_checked_in(root, &path, MAX_PEER_BYTES) else {
            continue;
        };
        let Ok(announcement) = serde_json::from_slice::<PeerAnnouncement>(&bytes) else {
            continue;
        };
        if announcement.device_id != device_id {
            continue;
        }
        if announcement.device_name.trim().is_empty()
            || announcement.device_name.chars().count() > 128
        {
            continue;
        }
        let Ok(public_key) = crate::core::storage::envelope::base64_decode(
            &announcement.public_key_b64,
        ) else {
            continue;
        };
        if public_key.len() != 32 {
            continue;
        }
        announcements.push(announcement);
    }

    let tx = env
        .db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("peer 扫描事务开启失败: {err}")))?;
    for announcement in announcements {
        match peer_repo::get_peer_conn(&tx, &announcement.device_id)? {
            None => {
                if peer_repo::insert_discovered_peer(
                    &tx,
                    &announcement.device_id,
                    announcement.device_name.trim(),
                    &announcement.public_key_b64,
                    env.now_ms,
                )? {
                    response.untrusted_peers_discovered += 1;
                }
            }
            Some(existing) => {
                if existing.public_key_b64 != announcement.public_key_b64 {
                    peer_repo::update_peer_announcement(
                        &tx,
                        &announcement.device_id,
                        announcement.device_name.trim(),
                        &announcement.public_key_b64,
                        env.now_ms,
                    )?;
                    if (existing.trusted || existing.last_verified_seq > 0)
                        && peer_repo::set_fork_quarantined(
                            &tx,
                            &announcement.device_id,
                            env.now_ms,
                        )?
                    {
                        response.fork_quarantined_peers += 1;
                    }
                } else {
                    peer_repo::update_peer_announcement(
                        &tx,
                        &announcement.device_id,
                        announcement.device_name.trim(),
                        &announcement.public_key_b64,
                        env.now_ms,
                    )?;
                }
            }
        }
    }
    tx.commit()
        .map_err(|err| IpcError::storage(format!("peer 扫描提交失败: {err}")))
}

fn process_peer_deltas(
    env: &SyncEnvironment<'_>,
    identity: &DeviceIdentity,
    root: &Path,
    peer: &SyncPeerRow,
    response: &mut SyncScanApplyResponse,
    affected_entity_ids: &mut Vec<String>,
) -> Result<(), IpcError> {
    let deltas_dir = ensure_sync_subdir(root, "deltas")?;
    let blobs_dir = ensure_sync_subdir(root, "blobs")?;

    let mut files: BTreeMap<u64, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(&deltas_dir)
        .map_err(|err| IpcError::storage(format!("读取 deltas 目录失败: {err}")))?
    {
        let entry = entry.map_err(|err| IpcError::storage(format!("遍历 deltas 失败: {err}")))?;
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if super::metadata_is_reparse(&path, &metadata) || !metadata.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok((device_id, seq_no)) = parse_delta_file_name(file_name) else {
            continue;
        };
        if device_id != peer.device_id {
            continue;
        }
        files.insert(seq_no, path);
    }

    let pending_rows = peer_repo::pending_for_peer(env.db, &peer.device_id)?;
    let mut pending: BTreeMap<u64, PendingDeltaRow> = BTreeMap::new();
    for row in pending_rows {
        if let Some(previous) = pending.get(&row.seq_no) {
            if previous.delta_hash != row.delta_hash {
                quarantine_peer(env, peer, response)?;
                return Ok(());
            }
        }
        pending.insert(row.seq_no, row);
    }

    let history = load_verified_history(env.db.conn(), &peer.device_id)?;
    let mut last_seq = peer.last_verified_seq;
    let mut last_hash = peer.last_verified_hash.clone();
    let mut seqs: BTreeSet<u64> = files.keys().copied().collect();
    seqs.extend(pending.keys().copied());

    for seq_no in seqs {
        if seq_no <= last_seq {
            let Some(path) = files.get(&seq_no) else {
                continue;
            };
            let Ok(envelope) = read_delta_envelope(root, path) else {
                // 云盘半写/占用中的历史分片：体面跳过，等待下次扫描
                continue;
            };
            if delta::verify_envelope_self(
                &envelope,
                env.vault_id,
                &peer.device_id,
                seq_no,
                &peer.public_key_b64,
            )
            .is_err()
            {
                quarantine_peer(env, peer, response)?;
                return Ok(());
            }
            let known = history.get(&seq_no).cloned();
            if let Some(known_hash) = known {
                if known_hash != envelope.delta_hash {
                    quarantine_peer(env, peer, response)?;
                    return Ok(());
                }
                response.duplicates_ignored += 1;
            } else if seq_no == last_seq
                && last_hash.as_deref() == Some(envelope.delta_hash.as_str())
            {
                response.duplicates_ignored += 1;
            } else {
                response.duplicates_ignored += 1;
            }
            continue;
        }

        if seq_no > last_seq.saturating_add(1) {
            let Some(path) = files.get(&seq_no) else {
                continue;
            };
            let Ok(envelope) = read_delta_envelope(root, path) else {
                // 云盘半写/未传完的未来分片：体面跳过，不中断本轮扫描
                response.pending_out_of_order += 1;
                continue;
            };
            if delta::verify_envelope_self(
                &envelope,
                env.vault_id,
                &peer.device_id,
                seq_no,
                &peer.public_key_b64,
            )
            .is_err()
            {
                quarantine_peer(env, peer, response)?;
                return Ok(());
            }
            if let Some(existing) = pending.get(&seq_no) {
                if existing.delta_hash != envelope.delta_hash {
                    quarantine_peer(env, peer, response)?;
                    return Ok(());
                }
            }
            if !pending.contains_key(&seq_no) {
                peer_repo::upsert_pending(
                    env.db.conn(),
                    peer_repo::PendingInsert {
                        device_id: &peer.device_id,
                        seq_no,
                        delta_hash: &envelope.delta_hash,
                        prev_hash: Some(&envelope.prev_hash),
                        missing_reason: "missing_predecessor",
                        referenced_blob_hashes_json: "[]",
                        received_at: env.now_ms,
                    },
                )?;
            }
            response.pending_out_of_order += 1;
            continue;
        }

        let Some(path) = files.get(&seq_no) else {
            continue;
        };
        let Ok(envelope) = read_delta_envelope(root, path) else {
            // 云盘未传完的当前顺序分片：体面暂停该 peer 推进，等待传输完成，绝不崩溃或污染主库
            response.pending_missing_blobs += 1;
            break;
        };
        if let Some(existing) = pending.get(&seq_no) {
            if existing.delta_hash != envelope.delta_hash {
                quarantine_peer(env, peer, response)?;
                return Ok(());
            }
        }
        let expected_prev = if last_seq == 0 {
            GENESIS_HASH.to_string()
        } else {
            last_hash
                .clone()
                .ok_or_else(|| IpcError::storage("peer 游标缺少上一包哈希"))?
        };
        if envelope.prev_hash != expected_prev {
            quarantine_peer(env, peer, response)?;
            return Ok(());
        }
        let payload = match delta::open_verified_delta(
            &envelope,
            env.sync_key,
            env.vault_id,
            &peer.device_id,
            seq_no,
            &expected_prev,
            &peer.public_key_b64,
        ) {
            Ok(payload) => payload,
            Err(_) => {
                quarantine_peer(env, peer, response)?;
                return Ok(());
            }
        };

        let mut hash_array = Vec::new();
        let mut valid_blobs = true;
        for transfer in &payload.blobs {
            if !is_lower_hex_64(&transfer.blob_id)
                || !is_lower_hex_64(&transfer.ciphertext_sha256)
            {
                valid_blobs = false;
                break;
            }
            hash_array.push(transfer.ciphertext_sha256.clone());
        }
        if !valid_blobs {
            quarantine_peer(env, peer, response)?;
            return Ok(());
        }
        let mut plaintexts: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut missing_blob = false;
        for transfer in &payload.blobs {
            match delta::read_blob_ciphertext(
                env.sync_key,
                &blobs_dir,
                &transfer.blob_id,
                &transfer.ciphertext_sha256,
            ) {
                Ok(plaintext) => plaintexts.push((transfer.blob_id.clone(), plaintext)),
                Err(_) => {
                    missing_blob = true;
                    break;
                }
            }
        }
        if missing_blob {
            let json = serde_json::to_string(&hash_array)
                .map_err(|err| IpcError::storage(format!("序列化缺块哈希失败: {err}")))?;
            peer_repo::upsert_pending(
                env.db.conn(),
                peer_repo::PendingInsert {
                    device_id: &peer.device_id,
                    seq_no,
                    delta_hash: &envelope.delta_hash,
                    prev_hash: Some(&envelope.prev_hash),
                    missing_reason: "missing_blob",
                    referenced_blob_hashes_json: &json,
                    received_at: env.now_ms,
                },
            )?;
            response.pending_missing_blobs += 1;
            return Ok(());
        }
        for (blob_id, plaintext) in &plaintexts {
            let stored = env
                .cold
                .put(plaintext, None)
                .map_err(|err| IpcError::storage(format!("写入同步冷块失败: {err}")))?;
            if stored.blob_id != *blob_id {
                return Err(IpcError::validation_failed(
                    "同步冷块落库后的 blob_id 与映射不一致",
                ));
            }
        }

        let outcome = apply_delta(
            env,
            &identity.device_id,
            peer,
            &payload,
            &envelope.delta_hash,
            seq_no,
        )?;
        response.applied_deltas += 1;
        response.applied_ops += outcome.applied_ops;
        response.conflicts_staged += outcome.conflicts_staged;
        affected_entity_ids.extend(outcome.affected_entity_ids);
        last_seq = seq_no;
        last_hash = Some(envelope.delta_hash.clone());
    }

    peer_repo::delete_stale_pending(env.db.conn(), &peer.device_id, last_seq)?;
    Ok(())
}

fn quarantine_peer(
    env: &SyncEnvironment<'_>,
    peer: &SyncPeerRow,
    response: &mut SyncScanApplyResponse,
) -> Result<(), IpcError> {
    if peer_repo::set_fork_quarantined(env.db.conn(), &peer.device_id, env.now_ms)? {
        response.fork_quarantined_peers += 1;
    }
    Ok(())
}

fn read_delta_envelope(root: &Path, path: &Path) -> Result<delta::DeltaEnvelope, IpcError> {
    let bytes = read_file_checked_in(root, path, MAX_DELTA_BYTES)?;
    serde_json::from_slice(&bytes)
        .map_err(|err| IpcError::validation_failed(format!("delta 头部 JSON 损坏: {err}")))
}

struct ApplyOutcome {
    applied_ops: u64,
    conflicts_staged: u64,
    affected_entity_ids: Vec<String>,
}

fn apply_delta(
    env: &SyncEnvironment<'_>,
    local_device_id: &str,
    peer: &SyncPeerRow,
    payload: &DeltaPayload,
    delta_hash: &str,
    seq_no: u64,
) -> Result<ApplyOutcome, IpcError> {
    let tx = env
        .db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("同步应用事务开启失败: {err}")))?;
    let mut state = load_export_state(&tx, env.vault_id, local_device_id)?;
    let mut outcome = ApplyOutcome {
        applied_ops: 0,
        conflicts_staged: 0,
        affected_entity_ids: Vec::new(),
    };

    for op in &payload.ops {
        let (op_entity_id, result) = match op {
            DeltaOp::EntityUpsert {
                snapshot,
                base_version,
                remote_updated_at,
                base_fields,
                changed_fields,
            } => (
                Some(snapshot.id.clone()),
                apply_entity_upsert(
                    &tx,
                    env,
                    payload,
                    snapshot,
                    *base_version,
                    *remote_updated_at,
                    base_fields,
                    changed_fields,
                    seq_no,
                    &mut state,
                )?,
            ),
            DeltaOp::EntityTombstone {
                entity_id,
                entity_type,
                display_name,
                base_version,
                remote_updated_at,
                base_fields,
            } => (
                Some(entity_id.clone()),
                apply_entity_tombstone(
                    &tx,
                    env,
                    payload,
                    entity_id,
                    entity_type,
                    display_name,
                    *base_version,
                    *remote_updated_at,
                    base_fields,
                    seq_no,
                    &mut state,
                )?,
            ),
            DeltaOp::EdgeUpsert {
                snapshot,
                base_version,
                remote_updated_at,
                base_fields,
                changed_fields,
            } => (
                None,
                apply_edge_upsert(
                    &tx,
                    snapshot,
                    *base_version,
                    *remote_updated_at,
                    base_fields,
                    changed_fields,
                    &mut state,
                )?,
            ),
            DeltaOp::EdgeDelete {
                edge_id,
                base_version,
                remote_updated_at,
                base_fields,
            } => (
                None,
                apply_edge_delete(
                    &tx,
                    edge_id,
                    *base_version,
                    *remote_updated_at,
                    base_fields,
                    &mut state,
                )?,
            ),
        };
        match result {
            OpOutcome::Applied => {
                outcome.applied_ops += 1;
                if let Some(eid) = op_entity_id {
                    outcome.affected_entity_ids.push(eid);
                }
            }
            OpOutcome::Staged => {
                outcome.conflicts_staged += 1;
                if let Some(eid) = op_entity_id {
                    outcome.affected_entity_ids.push(eid);
                }
            }
            OpOutcome::Noop => {}
        }
    }

    peer_repo::delete_stale_pending(&tx, &peer.device_id, seq_no)?;
    peer_repo::advance_verified(&tx, &peer.device_id, seq_no, delta_hash, env.now_ms)?;
    record_verified_history(&tx, &peer.device_id, seq_no, delta_hash)?;
    persist_export_state(&tx, &state)?;
    tx.commit()
        .map_err(|err| IpcError::storage(format!("同步应用事务提交失败: {err}")))?;
    Ok(outcome)
}

enum OpOutcome {
    Applied,
    Staged,
    Noop,
}

// ---------------------------------------------------------------------------
// 实体应用
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn apply_entity_upsert(
    conn: &Connection,
    env: &SyncEnvironment<'_>,
    payload: &DeltaPayload,
    snapshot: &EntitySnapshot,
    base_version: u64,
    remote_updated_at: i64,
    base_fields: &BTreeMap<String, Value>,
    changed_fields: &[String],
    seq_no: u64,
    state: &mut ExportState,
) -> Result<OpOutcome, IpcError> {
    let remote = validated_remote_entity(env.cold, snapshot)?;
    let remote_fields = remote.fields();
    let local = load_entity_snapshot(conn, &remote.id)?;

    let Some((local_snapshot, local_version)) = local else {
        let new_version = base_version.saturating_add(1).max(1);
        write_entity_row(conn, &remote, new_version)?;
        replace_entity_groups(conn, &remote.id, &remote.group_ids)?;
        insert_history_rows(
            conn,
            &remote.id,
            &BTreeMap::new(),
            &remote_fields,
            &changed_fields_or_all(base_fields, &remote_fields, changed_fields),
            remote_updated_at,
            seq_no,
            &payload.device_id,
        )?;
        refresh_password_fingerprints(conn, env.cold, env.pwd_hmac, &remote)?;
        state.entities.insert(
            remote.id.clone(),
            ExportBaseline {
                version: new_version,
                deleted: status_is_archived(&remote.status),
                snapshot: remote_fields,
            },
        );
        return Ok(OpOutcome::Applied);
    };

    let local_fields = local_snapshot.fields();
    let local_deleted = status_is_archived(&local_snapshot.status);
    if local_deleted {
        if local_version > base_version {
            let diffs = vec![status_diff(&local_snapshot, &remote.status)];
            stage_conflict(
                conn,
                env.cold,
                ConflictDraft {
                    entity_id: &remote.id,
                    local: &local_snapshot,
                    local_version,
                    remote_device_id: &payload.device_id,
                    remote_device_name: &payload.device_name,
                    remote_updated_at,
                    base_version,
                    kind: SyncConflictKind::DeleteVsEdit,
                    action: StagingAction::Update,
                    diffs,
                    remote: Some(&remote),
                },
            )?;
            return Ok(OpOutcome::Staged);
        }
        let new_version = local_version.saturating_add(1);
        write_entity_row(conn, &remote, new_version)?;
        replace_entity_groups(conn, &remote.id, &remote.group_ids)?;
        insert_history_rows(
            conn,
            &remote.id,
            &local_fields,
            &remote_fields,
            &changed_fields_or_all(base_fields, &remote_fields, changed_fields),
            remote_updated_at,
            seq_no,
            &payload.device_id,
        )?;
        refresh_password_fingerprints(conn, env.cold, env.pwd_hmac, &remote)?;
        state.entities.insert(
            remote.id.clone(),
            ExportBaseline {
                version: new_version,
                deleted: status_is_archived(&remote.status),
                snapshot: remote_fields,
            },
        );
        return Ok(OpOutcome::Applied);
    }

    if local_version <= base_version {
        let new_version = local_version.saturating_add(1);
        write_entity_row(conn, &remote, new_version)?;
        replace_entity_groups(conn, &remote.id, &remote.group_ids)?;
        insert_history_rows(
            conn,
            &remote.id,
            &local_fields,
            &remote_fields,
            &changed_fields_or_all(base_fields, &remote_fields, changed_fields),
            remote_updated_at,
            seq_no,
            &payload.device_id,
        )?;
        refresh_password_fingerprints(conn, env.cold, env.pwd_hmac, &remote)?;
        state.entities.insert(
            remote.id.clone(),
            ExportBaseline {
                version: new_version,
                deleted: status_is_archived(&remote.status),
                snapshot: remote_fields,
            },
        );
        return Ok(OpOutcome::Applied);
    }

    let local_changed = changed_keys(base_fields, &local_fields);
    let remote_changed: BTreeSet<String> = if changed_fields.is_empty() {
        changed_keys(base_fields, &remote_fields)
    } else {
        changed_fields.iter().cloned().collect()
    };
    let overlapping: Vec<String> = remote_changed
        .intersection(&local_changed)
        .filter(|field| {
            let remote_value = remote_fields.get(*field).cloned().unwrap_or(Value::Null);
            let local_value = local_fields.get(*field).cloned().unwrap_or(Value::Null);
            let base_value = base_fields.get(*field).cloned().unwrap_or(Value::Null);
            local_value != base_value && local_value != remote_value
        })
        .cloned()
        .collect();

    if !overlapping.is_empty() {
        let diffs = build_field_diffs(&local_fields, &remote_fields, &overlapping);
        stage_conflict(
            conn,
            env.cold,
            ConflictDraft {
                entity_id: &remote.id,
                local: &local_snapshot,
                local_version,
                remote_device_id: &payload.device_id,
                remote_device_name: &payload.device_name,
                remote_updated_at,
                base_version,
                kind: SyncConflictKind::FieldEdit,
                action: StagingAction::Update,
                diffs,
                remote: Some(&remote),
            },
        )?;
        return Ok(OpOutcome::Staged);
    }

    let mut merged_fields = local_fields.clone();
    for field in &remote_changed {
        match remote_fields.get(field) {
            Some(value) => {
                merged_fields.insert(field.clone(), value.clone());
            }
            None => {
                merged_fields.remove(field);
            }
        }
    }
    merged_fields.insert("id".to_string(), Value::String(remote.id.clone()));
    let merged_value = unflatten_json_fields(&merged_fields);
    let merged: EntitySnapshot = serde_json::from_value(merged_value)
        .map_err(|err| IpcError::validation_failed(format!("合并实体快照失败: {err}")))?;
    let merged = validated_remote_entity(env.cold, &merged)?;
    let merged_fields = merged.fields();
    let new_version = local_version.saturating_add(1);
    write_entity_row(conn, &merged, new_version)?;
    replace_entity_groups(conn, &merged.id, &merged.group_ids)?;
    insert_history_rows(
        conn,
        &merged.id,
        &local_fields,
        &merged_fields,
        &remote_changed.iter().cloned().collect::<Vec<_>>(),
        remote_updated_at,
        seq_no,
        &payload.device_id,
    )?;
    refresh_password_fingerprints(conn, env.cold, env.pwd_hmac, &merged)?;
    // 合并后仅把远端非重叠字段合入本机基线，本机未导出字段保持旧基线以便下次导出回传。
    let mut updated_base = state
        .entities
        .get(&merged.id)
        .map(|entry| entry.snapshot.clone())
        .unwrap_or_else(|| base_fields.clone());
    for field in &remote_changed {
        if !local_changed.contains(field) {
            match merged_fields.get(field) {
                Some(value) => {
                    updated_base.insert(field.clone(), value.clone());
                }
                None => {
                    updated_base.remove(field);
                }
            }
        }
    }
    state.entities.insert(
        merged.id.clone(),
        ExportBaseline {
            version: new_version,
            deleted: status_is_archived(&merged.status),
            snapshot: updated_base,
        },
    );
    Ok(OpOutcome::Applied)
}

#[allow(clippy::too_many_arguments)]
fn apply_entity_tombstone(
    conn: &Connection,
    env: &SyncEnvironment<'_>,
    payload: &DeltaPayload,
    entity_id: &str,
    entity_type: &str,
    display_name: &str,
    base_version: u64,
    remote_updated_at: i64,
    _base_fields: &BTreeMap<String, Value>,
    seq_no: u64,
    state: &mut ExportState,
) -> Result<OpOutcome, IpcError> {
    validate_entity_id(entity_id, "entity_id")?;
    let _ = entity_type;
    let _ = display_name;
    let Some((local_snapshot, local_version)) = load_entity_snapshot(conn, entity_id)? else {
        return Ok(OpOutcome::Noop);
    };
    if status_is_archived(&local_snapshot.status) {
        return Ok(OpOutcome::Noop);
    }
    if local_version > base_version {
        let diffs = vec![status_diff(&local_snapshot, "archived")];
        stage_conflict(
            conn,
            env.cold,
            ConflictDraft {
                entity_id,
                local: &local_snapshot,
                local_version,
                remote_device_id: &payload.device_id,
                remote_device_name: &payload.device_name,
                remote_updated_at,
                base_version,
                kind: SyncConflictKind::DeleteVsEdit,
                action: StagingAction::Archive,
                diffs,
                remote: None,
            },
        )?;
        return Ok(OpOutcome::Staged);
    }
    let new_version = local_version.saturating_add(1);
    let new_updated = remote_updated_at.max(local_snapshot.updated_at);
    conn.execute(
        "UPDATE entities SET status = 'archived', archived_at = ?2, updated_at = ?3, \
         version = ?4 WHERE id = ?1;",
        params![entity_id, remote_updated_at, new_updated, new_version as i64],
    )
    .map_err(|err| IpcError::storage(format!("应用同步墓碑失败: {err}")))?;
    let mut old_fields = local_snapshot.fields();
    let mut new_fields = old_fields.clone();
    old_fields.insert("status".to_string(), Value::String(local_snapshot.status.clone()));
    new_fields.insert("status".to_string(), Value::String("archived".to_string()));
    new_fields.insert(
        "archived_at".to_string(),
        Value::Number(remote_updated_at.into()),
    );
    new_fields.insert("updated_at".to_string(), Value::Number(new_updated.into()));
    insert_history_rows(
        conn,
        entity_id,
        &old_fields,
        &new_fields,
        &["status".to_string(), "archived_at".to_string()],
        remote_updated_at,
        seq_no,
        &payload.device_id,
    )?;
    state.entities.insert(
        entity_id.to_string(),
        ExportBaseline {
            version: new_version,
            deleted: true,
            snapshot: new_fields,
        },
    );
    Ok(OpOutcome::Applied)
}

fn validated_remote_entity(
    cold: &ColdStore,
    snapshot: &EntitySnapshot,
) -> Result<EntitySnapshot, IpcError> {
    validate_entity_id(&snapshot.id, "entity_id")?;
    let entity_type: EntityType =
        serde_json::from_value(Value::String(snapshot.entity_type.clone()))
            .map_err(|_| IpcError::validation_failed("同步实体类型非法"))?;
    let _status: RiskStatus = serde_json::from_value(Value::String(snapshot.status.clone()))
        .map_err(|_| IpcError::validation_failed("同步实体状态非法"))?;
    let display_name = snapshot.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "同步实体 display_name 必须为 1..=256 个字符",
        ));
    }
    let attributes: EntityAttributes = serde_json::from_value(snapshot.attributes.clone())
        .map_err(|_| IpcError::validation_failed("同步实体 attributes 非法"))?;
    if attributes.entity_type() != entity_type {
        return Err(IpcError::validation_failed(
            "同步实体 entity_type 与 attributes.kind 不一致",
        ));
    }
    repo::validate_entity_attributes(cold, &attributes).map_err(IpcError::from)?;
    if !snapshot.risk_propagation.is_array() || !snapshot.tags.is_array() {
        return Err(IpcError::validation_failed(
            "同步实体 risk/tags 必须是 JSON 数组",
        ));
    }
    let mut group_ids = Vec::new();
    for group_id in &snapshot.group_ids {
        validate_entity_id(group_id, "group_id")?;
        if !group_ids.contains(group_id) {
            group_ids.push(group_id.clone());
        }
    }
    if snapshot.created_at < 0 || snapshot.updated_at < 0 {
        return Err(IpcError::validation_failed("同步实体时间戳非法"));
    }
    Ok(EntitySnapshot {
        id: snapshot.id.clone(),
        entity_type: snapshot.entity_type.clone(),
        display_name: display_name.to_string(),
        region_code: snapshot.region_code.clone(),
        status: snapshot.status.clone(),
        attributes: serde_json::to_value(&attributes)
            .map_err(|err| IpcError::storage(format!("规范化 attributes 失败: {err}")))?,
        risk_propagation: snapshot.risk_propagation.clone(),
        tags: snapshot.tags.clone(),
        group_ids,
        created_at: snapshot.created_at,
        updated_at: snapshot.updated_at,
        archived_at: snapshot.archived_at,
    })
}

fn write_entity_row(
    conn: &Connection,
    entity: &EntitySnapshot,
    version: u64,
) -> Result<(), IpcError> {
    let attributes = serde_json::to_string(&entity.attributes)
        .map_err(|err| IpcError::storage(format!("序列化 attributes 失败: {err}")))?;
    let risk = serde_json::to_string(&entity.risk_propagation)
        .map_err(|err| IpcError::storage(format!("序列化 risk 失败: {err}")))?;
    let tags = serde_json::to_string(&entity.tags)
        .map_err(|err| IpcError::storage(format!("序列化 tags 失败: {err}")))?;
    conn.execute(
        "INSERT INTO entities (id, entity_type, display_name, region_code, status, \
         attributes_json, risk_json, tags_json, created_at, updated_at, archived_at, version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
         ON CONFLICT(id) DO UPDATE SET entity_type = excluded.entity_type, \
             display_name = excluded.display_name, region_code = excluded.region_code, \
             status = excluded.status, attributes_json = excluded.attributes_json, \
             risk_json = excluded.risk_json, tags_json = excluded.tags_json, \
             updated_at = excluded.updated_at, archived_at = excluded.archived_at, \
             version = excluded.version;",
        params![
            entity.id,
            entity.entity_type,
            entity.display_name,
            entity.region_code,
            entity.status,
            attributes,
            risk,
            tags,
            entity.created_at,
            entity.updated_at,
            entity.archived_at,
            version as i64,
        ],
    )
    .map_err(|err| IpcError::storage(format!("应用同步实体失败: {err}")))?;
    Ok(())
}

fn replace_entity_groups(
    conn: &Connection,
    entity_id: &str,
    group_ids: &[String],
) -> Result<(), IpcError> {
    conn.execute(
        "DELETE FROM entity_groups WHERE entity_id = ?1;",
        [entity_id],
    )
    .map_err(|err| IpcError::storage(format!("清理实体分组失败: {err}")))?;
    for group_id in group_ids {
        conn.execute(
            "INSERT OR IGNORE INTO entity_groups (entity_id, group_id) \
             SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM groups WHERE id = ?2);",
            params![entity_id, group_id],
        )
        .map_err(|err| IpcError::storage(format!("写入实体分组失败: {err}")))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_history_rows(
    conn: &Connection,
    entity_id: &str,
    old_fields: &BTreeMap<String, Value>,
    new_fields: &BTreeMap<String, Value>,
    changed: &[String],
    changed_at: i64,
    seq_no: u64,
    remote_device_id: &str,
) -> Result<(), IpcError> {
    let batch_id = format!("sync_{remote_device_id}_{seq_no:08}");
    for field in changed {
        let old_value = old_fields.get(field).cloned().unwrap_or(Value::Null);
        let new_value = new_fields.get(field).cloned().unwrap_or(Value::Null);
        if old_value == new_value {
            continue;
        }
        let id = format!(
            "fh_sync_{}",
            &crypto::sha256_hex(
                format!("{entity_id}:{field}:{changed_at}:{remote_device_id}").as_bytes()
            )[..24]
        );
        let sensitive = is_sensitive_field(field);
        let old_masked = if sensitive {
            (!old_value.is_null()).then(|| "••••••••".to_string())
        } else {
            mask_json_for_history(&old_value)
        };
        let new_masked = if sensitive {
            (!new_value.is_null()).then(|| "••••••••".to_string())
        } else {
            mask_json_for_history(&new_value)
        };
        conn.execute(
            "INSERT OR IGNORE INTO field_history \
             (id, entity_id, field_path, old_value_masked, new_value_masked, \
              old_value_ref_json, new_value_ref_json, change_source, actor, \
              changed_at, batch_id, restored_from_id, note) \
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, 'migration', 'system', ?6, ?7, NULL, 'sync');",
            params![
                id,
                entity_id,
                field,
                old_masked,
                new_masked,
                changed_at.max(0),
                batch_id,
            ],
        )
        .map_err(|err| IpcError::storage(format!("写入同步字段历史失败: {err}")))?;
    }
    Ok(())
}

fn refresh_password_fingerprints(
    conn: &Connection,
    cold: &ColdStore,
    pwd: &PwdHmacKey,
    entity: &EntitySnapshot,
) -> Result<(), IpcError> {
    let mut blob_ids = BTreeSet::new();
    collect_password_blob_ids(&entity.attributes, &mut blob_ids);
    for blob_id in blob_ids {
        let plaintext = cold
            .get(&blob_id)
            .map_err(|err| IpcError::storage(format!("读取密码冷块失败: {err}")))?;
        let hmac_hex = crypto::hmac_sha256_hex(pwd.as_bytes(), &plaintext);
        let id = format!(
            "pfp_sync_{}",
            &crypto::sha256_hex(format!("{}:{blob_id}", entity.id).as_bytes())[..24]
        );
        conn.execute(
            "INSERT INTO password_fingerprints \
             (id, entity_id, source_kind, cold_blob_id, hmac_hex, hmac_version, created_at) \
             VALUES (?1, ?2, 'entity_current', ?3, ?4, ?5, ?6) \
             ON CONFLICT(entity_id, source_kind, cold_blob_id, hmac_version) \
             DO UPDATE SET hmac_hex = excluded.hmac_hex, created_at = excluded.created_at;",
            params![
                id,
                entity.id,
                blob_id,
                hmac_hex,
                crate::password_pattern::HMAC_VERSION,
                entity.updated_at.max(0),
            ],
        )
        .map_err(|err| IpcError::storage(format!("写入密码指纹失败: {err}")))?;
    }
    Ok(())
}

fn collect_password_blob_ids(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            let is_password = map
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind == "password");
            if is_password {
                if let Some(blob_id) = map.get("cold_blob_id").and_then(Value::as_str) {
                    if is_lower_hex_64(blob_id) {
                        out.insert(blob_id.to_string());
                    }
                }
            }
            for child in map.values() {
                collect_password_blob_ids(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_password_blob_ids(child, out);
            }
        }
        _ => {}
    }
}

fn changed_keys(
    base: &BTreeMap<String, Value>,
    current: &BTreeMap<String, Value>,
) -> BTreeSet<String> {
    let mut keys: BTreeSet<&String> = base.keys().collect();
    keys.extend(current.keys());
    keys.into_iter()
        .filter(|key| base.get(*key) != current.get(*key))
        .cloned()
        .collect()
}

fn changed_fields_or_all(
    base: &BTreeMap<String, Value>,
    remote: &BTreeMap<String, Value>,
    declared: &[String],
) -> Vec<String> {
    if declared.is_empty() {
        changed_keys(base, remote).into_iter().collect()
    } else {
        declared.to_vec()
    }
}

// ---------------------------------------------------------------------------
// 边应用
// ---------------------------------------------------------------------------

fn apply_edge_upsert(
    conn: &Connection,
    snapshot: &EdgeSnapshot,
    base_version: u64,
    _remote_updated_at: i64,
    _base_fields: &BTreeMap<String, Value>,
    _changed_fields: &[String],
    state: &mut ExportState,
) -> Result<OpOutcome, IpcError> {
    let edge = validated_remote_edge(snapshot)?;
    let endpoints: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM entities WHERE id IN (?1, ?2);",
            params![edge.from_entity_id, edge.to_entity_id],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(format!("检查边端点失败: {err}")))?;
    if endpoints < 2 {
        return Ok(OpOutcome::Noop);
    }
    let local_version: Option<i64> = conn
        .query_row(
            "SELECT version FROM edges WHERE id = ?1;",
            [edge.id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(format!("读取边版本失败: {err}")))?;
    let new_version = match local_version {
        Some(version) => version.max(0) as u64 + 1,
        None => base_version.saturating_add(1).max(1),
    };
    let group_id = match edge.group_id.as_ref() {
        Some(group_id) => {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?1);",
                    [group_id.as_str()],
                    |row| row.get(0),
                )
                .map_err(|err| IpcError::storage(format!("检查边分组失败: {err}")))?;
            (exists != 0).then(|| group_id.clone())
        }
        None => None,
    };
    let metadata = serde_json::to_string(&edge.metadata)
        .map_err(|err| IpcError::storage(format!("序列化边 metadata 失败: {err}")))?;
    let risk = serde_json::to_string(&edge.risk_propagation)
        .map_err(|err| IpcError::storage(format!("序列化边 risk 失败: {err}")))?;
    conn.execute(
        "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, group_id, \
         first_seen_at, last_seen_at, metadata_json, risk_json, created_at, version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(id) DO UPDATE SET from_entity_id = excluded.from_entity_id, \
             to_entity_id = excluded.to_entity_id, relation = excluded.relation, \
             group_id = excluded.group_id, first_seen_at = excluded.first_seen_at, \
             last_seen_at = excluded.last_seen_at, metadata_json = excluded.metadata_json, \
             risk_json = excluded.risk_json, version = excluded.version;",
        params![
            edge.id,
            edge.from_entity_id,
            edge.to_entity_id,
            edge.relation,
            group_id,
            edge.first_seen_at,
            edge.last_seen_at,
            metadata,
            risk,
            edge.created_at,
            new_version as i64,
        ],
    )
    .map_err(|err| IpcError::storage(format!("应用同步边失败: {err}")))?;
    state.edges.insert(
        edge.id.clone(),
        ExportBaseline {
            version: new_version,
            deleted: false,
            snapshot: edge.fields(),
        },
    );
    Ok(OpOutcome::Applied)
}

fn apply_edge_delete(
    conn: &Connection,
    edge_id: &str,
    base_version: u64,
    _remote_updated_at: i64,
    base_fields: &BTreeMap<String, Value>,
    state: &mut ExportState,
) -> Result<OpOutcome, IpcError> {
    validate_entity_id(edge_id, "edge_id")?;
    let existing = load_edge_snapshot(conn, edge_id)?;
    let deleted = conn
        .execute("DELETE FROM edges WHERE id = ?1;", [edge_id])
        .map_err(|err| IpcError::storage(format!("删除同步边失败: {err}")))?;
    let (version, snapshot) = match existing {
        Some((snapshot, version)) => (version.saturating_add(1), snapshot.fields()),
        None => (base_version, base_fields.clone()),
    };
    state.edges.insert(
        edge_id.to_string(),
        ExportBaseline {
            version,
            deleted: true,
            snapshot,
        },
    );
    Ok(if deleted > 0 {
        OpOutcome::Applied
    } else {
        OpOutcome::Noop
    })
}

fn validated_remote_edge(snapshot: &EdgeSnapshot) -> Result<EdgeSnapshot, IpcError> {
    validate_entity_id(&snapshot.id, "edge_id")?;
    validate_entity_id(&snapshot.from_entity_id, "edge.from_entity_id")?;
    validate_entity_id(&snapshot.to_entity_id, "edge.to_entity_id")?;
    if snapshot.from_entity_id == snapshot.to_entity_id {
        return Err(IpcError::validation_failed("同步边端点不得相同"));
    }
    let relation: EdgeRelation =
        serde_json::from_value(Value::String(snapshot.relation.clone()))
            .map_err(|_| IpcError::validation_failed("同步边关系类型非法"))?;
    if let Some(group_id) = &snapshot.group_id {
        validate_entity_id(group_id, "edge.group_id")?;
    }
    if !snapshot.metadata.is_object() || !snapshot.risk_propagation.is_array() {
        return Err(IpcError::validation_failed(
            "同步边 metadata/risk 类型非法",
        ));
    }
    if snapshot.created_at < 0 {
        return Err(IpcError::validation_failed("同步边时间戳非法"));
    }
    let relation = serde_json::to_value(relation)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or(snapshot.relation.clone());
    Ok(EdgeSnapshot {
        id: snapshot.id.clone(),
        from_entity_id: snapshot.from_entity_id.clone(),
        to_entity_id: snapshot.to_entity_id.clone(),
        relation,
        group_id: snapshot.group_id.clone(),
        first_seen_at: snapshot.first_seen_at,
        last_seen_at: snapshot.last_seen_at,
        metadata: snapshot.metadata.clone(),
        risk_propagation: snapshot.risk_propagation.clone(),
        created_at: snapshot.created_at,
    })
}

// ---------------------------------------------------------------------------
// 冲突入闸
// ---------------------------------------------------------------------------

struct ConflictDraft<'a> {
    entity_id: &'a str,
    local: &'a EntitySnapshot,
    local_version: u64,
    remote_device_id: &'a str,
    remote_device_name: &'a str,
    remote_updated_at: i64,
    base_version: u64,
    kind: SyncConflictKind,
    action: StagingAction,
    diffs: Vec<SyncConflictFieldDiff>,
    remote: Option<&'a EntitySnapshot>,
}

fn stage_conflict(
    conn: &Connection,
    cold: &ColdStore,
    draft: ConflictDraft<'_>,
) -> Result<(), IpcError> {
    let expected_revision = format!("rev_{}", draft.local_version);
    let remote = draft.remote.unwrap_or(draft.local);
    let entity_type: EntityType =
        serde_json::from_value(Value::String(remote.entity_type.clone()))
            .map_err(|_| IpcError::validation_failed("冲突实体类型非法"))?;
    let status = if draft.action == StagingAction::Archive {
        RiskStatus::Archived
    } else {
        serde_json::from_value(Value::String(remote.status.clone()))
            .map_err(|_| IpcError::validation_failed("冲突实体状态非法"))?
    };
    let attributes = match draft.action {
        StagingAction::Update => Some(
            serde_json::from_value::<EntityAttributes>(remote.attributes.clone())
                .map_err(|_| IpcError::validation_failed("冲突实体 attributes 非法"))?,
        ),
        _ => None,
    };
    let tags: Vec<String> = remote
        .tags
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let detail = SyncConflictDetail {
        entity_id: draft.entity_id.to_string(),
        display_name: draft.local.display_name.clone(),
        remote_device_id: draft.remote_device_id.to_string(),
        remote_device_name: draft.remote_device_name.to_string(),
        remote_updated_at: draft.remote_updated_at,
        base_version: draft.base_version,
        local_version: draft.local_version,
        conflict_kind: draft.kind,
        field_diffs: draft.diffs.clone(),
    };
    let changed_fields: Vec<String> = draft.diffs.iter().map(|diff| diff.field.clone()).collect();
    let cold_pointer_count = draft
        .diffs
        .iter()
        .filter(|diff| diff.local_cold_blob_ref.is_some() || diff.remote_cold_blob_ref.is_some())
        .count() as u32;
    let diff_summary = StagingDiffSummary {
        total_items: 1,
        entity_creates: None,
        entity_updates: (draft.action == StagingAction::Update).then_some(1),
        entity_merges: None,
        entity_archives: (draft.action == StagingAction::Archive).then_some(1),
        edge_changes: None,
        changed_fields,
        cold_blob_pointer_count: Some(cold_pointer_count),
        summary_text: Some(format!(
            "同步冲突 {}（{}）",
            draft.entity_id,
            match draft.kind {
                SyncConflictKind::FieldEdit => "field_edit",
                SyncConflictKind::DeleteVsEdit => "delete_vs_edit",
            }
        )),
        warnings: Vec::new(),
        sync_conflict: Some(detail),
    };
    let request = CreateStagingProposalRequest {
        source: StagingSource::SyncConflict,
        actor: Actor::System,
        target_entity_id: Some(draft.entity_id.to_string()),
        expected_target_revision: Some(expected_revision.clone()),
        action: draft.action,
        payload: StagingPayload {
            entity_items: vec![StagingEntityItem {
                item_id: item_id_for(draft.entity_id),
                action: draft.action,
                target_entity_id: Some(draft.entity_id.to_string()),
                expected_target_revision: Some(expected_revision),
                entity_type,
                display_name: Some(remote.display_name.clone()),
                region_code: remote.region_code.clone(),
                group_ids: remote.group_ids.clone(),
                status: Some(status),
                tags,
                attributes,
                field_patches: Vec::new(),
                cold_blob_refs: Vec::new(),
            }],
            edge_items: Vec::new(),
            note: None,
        },
        diff_summary: Some(diff_summary),
    };
    staging::insert_proposal_in_tx(conn, cold, &request)?;
    Ok(())
}

fn item_id_for(entity_id: &str) -> String {
    format!(
        "item_sync_{}",
        &crypto::sha256_hex(entity_id.as_bytes())[..24]
    )
}

fn status_diff(local: &EntitySnapshot, remote_status: &str) -> SyncConflictFieldDiff {
    SyncConflictFieldDiff {
        field: "status".to_string(),
        local_value: Some(local.status.clone()),
        remote_value: Some(remote_status.to_string()),
        sensitive: false,
        local_secret_ref: None,
        remote_secret_ref: None,
        local_cold_blob_ref: None,
        remote_cold_blob_ref: None,
    }
}

fn build_field_diffs(
    local_fields: &BTreeMap<String, Value>,
    remote_fields: &BTreeMap<String, Value>,
    fields: &[String],
) -> Vec<SyncConflictFieldDiff> {
    let mut seen = HashSet::new();
    let mut diffs = Vec::new();
    for field in fields {
        if !seen.insert(field.clone()) {
            continue;
        }
        let local_value = local_fields.get(field).cloned().unwrap_or(Value::Null);
        let remote_value = remote_fields.get(field).cloned().unwrap_or(Value::Null);
        let sensitive = is_sensitive_field(field);
        if sensitive {
            diffs.push(SyncConflictFieldDiff {
                field: field.clone(),
                local_value: None,
                remote_value: None,
                sensitive: true,
                local_secret_ref: None,
                remote_secret_ref: None,
                local_cold_blob_ref: extract_cold_blob_ref(&local_value),
                remote_cold_blob_ref: extract_cold_blob_ref(&remote_value),
            });
        } else {
            diffs.push(SyncConflictFieldDiff {
                field: field.clone(),
                local_value: display_value(&local_value),
                remote_value: display_value(&remote_value),
                sensitive: false,
                local_secret_ref: None,
                remote_secret_ref: None,
                local_cold_blob_ref: None,
                remote_cold_blob_ref: None,
            });
        }
    }
    diffs
}

fn is_sensitive_field(field: &str) -> bool {
    let field = field.to_ascii_lowercase();
    [
        "password",
        "secret",
        "totp",
        "backup_code",
        "cvv",
        "pan",
        "token",
        "credential",
        "private_key",
        "otp",
        "security_answer",
        "seed",
        "number_ref",
    ]
    .iter()
    .any(|needle| field.contains(needle))
}

fn extract_cold_blob_ref(value: &Value) -> Option<ColdBlobRef> {
    let blob_id = match value {
        Value::String(text) if is_lower_hex_64(text) => text.clone(),
        _ => {
            let mut ids = BTreeSet::new();
            collect_cold_blob_ids(value, &mut ids);
            ids.into_iter().next()?
        }
    };
    Some(ColdBlobRef {
        blob_id,
        byte_len: 0,
        mime: None,
        created_at: 0,
    })
}

fn display_value(value: &Value) -> Option<String> {
    if value.is_null() {
        None
    } else if let Some(text) = value.as_str() {
        Some(text.chars().take(512).collect())
    } else {
        Some(value.to_string().chars().take(512).collect())
    }
}

// ---------------------------------------------------------------------------
// 本地快照读取
// ---------------------------------------------------------------------------

type RawEntityRow = (
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    String,
    i64,
    i64,
    Option<i64>,
    i64,
);

fn load_all_entities(
    db: &SqlCipherDb,
) -> Result<BTreeMap<String, (EntitySnapshot, u64)>, IpcError> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    {
        let mut stmt = db
            .conn()
            .prepare("SELECT entity_id, group_id FROM entity_groups ORDER BY entity_id, group_id;")
            .map_err(|err| IpcError::storage(format!("准备实体分组查询失败: {err}")))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(|err| IpcError::storage(format!("查询实体分组失败: {err}")))?;
        for row in rows {
            let (entity_id, group_id) =
                row.map_err(|err| IpcError::storage(format!("读取实体分组失败: {err}")))?;
            groups.entry(entity_id).or_default().push(group_id);
        }
    }
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, region_code, status, attributes_json, \
             risk_json, tags_json, created_at, updated_at, archived_at, version \
             FROM entities ORDER BY id;",
        )
        .map_err(|err| IpcError::storage(format!("准备实体导出查询失败: {err}")))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                (
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Option<i64>>(10)?,
                    row.get::<_, i64>(11)?,
                ),
            ))
        })
        .map_err(|err| IpcError::storage(format!("查询实体导出失败: {err}")))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (id, raw) = row.map_err(|err| IpcError::storage(format!("读取实体失败: {err}")))?;
        let version = raw.10.max(0) as u64;
        let snapshot = raw_entity_to_snapshot(id.clone(), raw, groups.remove(&id).unwrap_or_default())?;
        out.insert(id, (snapshot, version));
    }
    Ok(out)
}

fn raw_entity_to_snapshot(
    id: String,
    raw: RawEntityRow,
    group_ids: Vec<String>,
) -> Result<EntitySnapshot, IpcError> {
    let attributes: Value = serde_json::from_str(&raw.4)
        .map_err(|err| IpcError::storage(format!("实体 attributes JSON 损坏: {err}")))?;
    let risk_propagation: Value = serde_json::from_str(&raw.5)
        .map_err(|err| IpcError::storage(format!("实体 risk JSON 损坏: {err}")))?;
    let tags: Value = serde_json::from_str(&raw.6)
        .map_err(|err| IpcError::storage(format!("实体 tags JSON 损坏: {err}")))?;
    Ok(EntitySnapshot {
        id,
        entity_type: raw.0,
        display_name: raw.1,
        region_code: raw.2,
        status: raw.3,
        attributes,
        risk_propagation,
        tags,
        group_ids,
        created_at: raw.7,
        updated_at: raw.8,
        archived_at: raw.9,
    })
}

fn load_entity_snapshot(
    conn: &Connection,
    entity_id: &str,
) -> Result<Option<(EntitySnapshot, u64)>, IpcError> {
    let raw = conn
        .query_row(
            "SELECT entity_type, display_name, region_code, status, attributes_json, \
             risk_json, tags_json, created_at, updated_at, archived_at, version \
             FROM entities WHERE id = ?1;",
            [entity_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, Option<i64>>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()
        .map_err(|err| IpcError::storage(format!("读取本地实体失败: {err}")))?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut groups = Vec::new();
    let mut stmt = conn
        .prepare("SELECT group_id FROM entity_groups WHERE entity_id = ?1 ORDER BY group_id;")
        .map_err(|err| IpcError::storage(format!("准备实体分组读取失败: {err}")))?;
    let rows = stmt
        .query_map([entity_id], |row| row.get::<_, String>(0))
        .map_err(|err| IpcError::storage(format!("查询实体分组失败: {err}")))?;
    for row in rows {
        groups.push(row.map_err(|err| IpcError::storage(format!("读取实体分组失败: {err}")))?);
    }
    let version = raw.10.max(0) as u64;
    Ok(Some((
        raw_entity_to_snapshot(entity_id.to_string(), raw, groups)?,
        version,
    )))
}

fn load_all_edges(db: &SqlCipherDb) -> Result<BTreeMap<String, (EdgeSnapshot, u64)>, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, \
             last_seen_at, metadata_json, risk_json, created_at, version \
             FROM edges ORDER BY id;",
        )
        .map_err(|err| IpcError::storage(format!("准备边导出查询失败: {err}")))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })
        .map_err(|err| IpcError::storage(format!("查询边导出失败: {err}")))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let raw = row.map_err(|err| IpcError::storage(format!("读取边失败: {err}")))?;
        let id = raw.0.clone();
        let version = raw.10.max(0) as u64;
        out.insert(id, (raw_edge_to_snapshot(raw)?, version));
    }
    Ok(out)
}

type RawEdgeRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    String,
    String,
    i64,
    i64,
);

fn raw_edge_to_snapshot(raw: RawEdgeRow) -> Result<EdgeSnapshot, IpcError> {
    let metadata: Value = serde_json::from_str(&raw.7)
        .map_err(|err| IpcError::storage(format!("边 metadata JSON 损坏: {err}")))?;
    let risk_propagation: Value = serde_json::from_str(&raw.8)
        .map_err(|err| IpcError::storage(format!("边 risk JSON 损坏: {err}")))?;
    Ok(EdgeSnapshot {
        id: raw.0,
        from_entity_id: raw.1,
        to_entity_id: raw.2,
        relation: raw.3,
        group_id: raw.4,
        first_seen_at: raw.5,
        last_seen_at: raw.6,
        metadata,
        risk_propagation,
        created_at: raw.9,
    })
}

fn load_edge_snapshot(
    conn: &Connection,
    edge_id: &str,
) -> Result<Option<(EdgeSnapshot, u64)>, IpcError> {
    let raw = conn
        .query_row(
            "SELECT id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, \
             last_seen_at, metadata_json, risk_json, created_at, version \
             FROM edges WHERE id = ?1;",
            [edge_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()
        .map_err(|err| IpcError::storage(format!("读取本地边失败: {err}")))?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let version = raw.10.max(0) as u64;
    Ok(Some((raw_edge_to_snapshot(raw)?, version)))
}

// ---------------------------------------------------------------------------
// 已验证历史
// ---------------------------------------------------------------------------

type HistoryState = BTreeMap<String, BTreeMap<String, String>>;

fn history_key(seq_no: u64) -> String {
    format!("{seq_no:020}")
}

fn load_history_state(conn: &Connection) -> Result<HistoryState, IpcError> {
    let Some(raw) = identity::read_meta(conn, META_VERIFIED_HISTORY_JSON)? else {
        return Ok(HistoryState::new());
    };
    serde_json::from_str(&raw)
        .map_err(|err| IpcError::storage(format!("已验证历史 JSON 损坏: {err}")))
}

fn load_verified_history(
    conn: &Connection,
    device_id: &str,
) -> Result<BTreeMap<u64, String>, IpcError> {
    let state = load_history_state(conn)?;
    let mut out = BTreeMap::new();
    if let Some(entries) = state.get(device_id) {
        for (key, hash) in entries {
            if let Ok(seq_no) = key.parse::<u64>() {
                out.insert(seq_no, hash.clone());
            }
        }
    }
    Ok(out)
}

fn record_verified_history(
    conn: &Connection,
    device_id: &str,
    seq_no: u64,
    delta_hash: &str,
) -> Result<(), IpcError> {
    let mut state = load_history_state(conn)?;
    {
        let entries = state.entry(device_id.to_string()).or_default();
        entries.insert(history_key(seq_no), delta_hash.to_string());
        if entries.len() > 4096 {
            let mut seqs: Vec<u64> = entries
                .keys()
                .filter_map(|key| key.parse::<u64>().ok())
                .collect();
            seqs.sort_unstable();
            let remove = entries.len().saturating_sub(4096);
            for old in seqs.into_iter().take(remove) {
                entries.remove(&history_key(old));
            }
        }
    }
    let encoded = serde_json::to_string(&state)
        .map_err(|err| IpcError::storage(format!("序列化已验证历史失败: {err}")))?;
    identity::upsert_meta(conn, META_VERIFIED_HISTORY_JSON, &encoded)
}

fn peer_to_dto(row: SyncPeerRow) -> SyncPeerDto {
    SyncPeerDto {
        device_id: row.device_id,
        device_name: row.device_name,
        public_key_b64: row.public_key_b64,
        trusted: row.trusted,
        last_verified_seq: row.last_verified_seq,
        last_verified_hash: row.last_verified_hash,
        fork_quarantined: row.fork_quarantined,
        pending_count: row.pending_count,
        updated_at: row.updated_at,
    }
}

/// Wave R5-1 需求 3 · 与 UX 指挥对齐的本地云盘目录加密同步状态契约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDirSyncStatusDto {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_dir_path: Option<String>,
    pub webdav_enabled: bool,
    pub device_id: String,
    pub trusted_peer_count: u64,
    /// `"idle"` | `"dir_offline"` | `"permission_denied"` | `"partial_fragments_waiting"` | `"tampered_fragment_skipped"`
    pub health_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at_ms: Option<i64>,
    pub pending_conflict_count: u64,
    pub skipped_partial_count: u64,
    pub quarantined_peer_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_notice: Option<String>,
}

/// 探测本地云盘目录同步通道状态（零网络、只读探测目录离线/权限/云盘半写残片/篡改隔离/待审冲突数）。
pub fn cloud_dir_sync_status(env: &SyncEnvironment<'_>) -> Result<CloudDirSyncStatusDto, IpcError> {
    let config = load_config(env)?;
    let identity = identity::ensure_device_identity(env.db, env.cold)?;
    let peers = peer_repo::list_peers(env.db)?;
    let trusted_peer_count = peers
        .iter()
        .filter(|p| p.device_id != identity.device_id && p.trusted && !p.fork_quarantined)
        .count() as u64;
    let quarantined_peer_count = peers.iter().filter(|p| p.fork_quarantined).count() as u64;

    let pending_conflict_count: u64 = env
        .db
        .conn()
        .query_row(
            "SELECT COUNT(1) FROM staging_proposals WHERE source = 'sync_conflict' AND status = 'pending';",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as u64;

    if !config.enabled || config.sync_folder_path.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return Ok(CloudDirSyncStatusDto {
            enabled: config.enabled,
            sync_dir_path: config.sync_folder_path,
            webdav_enabled: config.webdav_enabled,
            device_id: identity.device_id,
            trusted_peer_count,
            health_state: "idle".to_string(),
            last_sync_at_ms: config.last_sync_at_ms,
            pending_conflict_count,
            skipped_partial_count: 0,
            quarantined_peer_count,
            human_notice: None,
        });
    }

    let raw_folder = config.sync_folder_path.as_deref().unwrap_or("");
    let path = Path::new(raw_folder);
    if !path.exists() {
        return Ok(CloudDirSyncStatusDto {
            enabled: true,
            sync_dir_path: config.sync_folder_path,
            webdav_enabled: config.webdav_enabled,
            device_id: identity.device_id,
            trusted_peer_count,
            health_state: "dir_offline".to_string(),
            last_sync_at_ms: config.last_sync_at_ms,
            pending_conflict_count,
            skipped_partial_count: 0,
            quarantined_peer_count,
            human_notice: Some(
                "本地同步目录当前离线或未挂载，请检查云盘（OneDrive/iCloud/Dropbox）或共享目录连接".to_string(),
            ),
        });
    }

    if fs::read_dir(path).is_err() {
        return Ok(CloudDirSyncStatusDto {
            enabled: true,
            sync_dir_path: config.sync_folder_path,
            webdav_enabled: config.webdav_enabled,
            device_id: identity.device_id,
            trusted_peer_count,
            health_state: "permission_denied".to_string(),
            last_sync_at_ms: config.last_sync_at_ms,
            pending_conflict_count,
            skipped_partial_count: 0,
            quarantined_peer_count,
            human_notice: Some("同步目录读写权限不足，请检查当前用户对该目录的访问权限".to_string()),
        });
    }

    let mut skipped_partial_count = 0u64;
    let deltas_dir = path.join("deltas");
    if let Ok(entries) = fs::read_dir(&deltas_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.ends_with(".tmp") || fname.ends_with(".part") || fname.ends_with(".partial") {
                skipped_partial_count += 1;
                continue;
            }
            if fname.ends_with(".avdelta") && read_delta_envelope(path, &p).is_err() {
                skipped_partial_count += 1;
            }
        }
    }

    let (health_state, human_notice) = if quarantined_peer_count > 0 {
        (
            "tampered_fragment_skipped".to_string(),
            Some(format!(
                "检测到 {quarantined_peer_count} 台设备的异常/篡改分片并已自动隔离，主库未受污染"
            )),
        )
    } else if skipped_partial_count > 0 {
        (
            "partial_fragments_waiting".to_string(),
            Some(format!(
                "检测到 {skipped_partial_count} 个云盘传输中的未完成分片，已体面跳过并等待完整同步"
            )),
        )
    } else {
        ("idle".to_string(), None)
    };

    Ok(CloudDirSyncStatusDto {
        enabled: true,
        sync_dir_path: config.sync_folder_path,
        webdav_enabled: config.webdav_enabled,
        device_id: identity.device_id,
        trusted_peer_count,
        health_state,
        last_sync_at_ms: config.last_sync_at_ms,
        pending_conflict_count,
        skipped_partial_count,
        quarantined_peer_count,
        human_notice,
    })
}

#[cfg(test)]
mod r5_cloud_dir_tests {
    use super::*;
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use crate::core::crypto::PwdHmacKey;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn r5_cloud_dir_sync_gracefully_skips_partial_fragments_and_reports_health() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "anchor_vault_r5_sync_dir_{}_{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let data_a = root.join("dev_a");
        let sync_dir = root.join("cloud_sync_folder");
        fs::create_dir_all(&data_a).unwrap();
        fs::create_dir_all(&sync_dir).unwrap();

        let mut db = SqlCipherDb::open(&data_a.join("vault.db"), &[0x11u8; 32]).unwrap();
        db.initialize().unwrap();
        let cold = ColdStore::new(&data_a, [0x22u8; 32]).unwrap();
        let pwd_hmac = PwdHmacKey::from_bytes([0x33u8; 32]);
        let sync_key = [0x44u8; 32];
        let vault_id = "550e8400-e29b-41d4-a716-446655440000";

        let env = SyncEnvironment {
            db: &db,
            cold: &cold,
            pwd_hmac: &pwd_hmac,
            sync_key: &sync_key,
            vault_id,
            data_dir: &data_a,
            now_ms: 1_750_000_000_000,
        };

        // 1) 配置本地云盘同步目录（零 URL、零服务器账号）
        update_config(
            &env,
            UpdateSyncConfigRequest {
                enabled: Some(true),
                sync_folder_path: Some(sync_dir.to_string_lossy().to_string()),
                clear_sync_folder: false,
                device_name: Some("Laptop-A".to_string()),
                exclude_mail_messages: None,
                webdav_enabled: Some(false),
                webdav_endpoint: None,
                webdav_username: None,
                webdav_password: None,
                clear_webdav_password: false,
                webdav_tls_pinned_sha256: None,
            },
        )
        .expect("configure local cloud sync dir");

        // 2) 模拟 OneDrive/iCloud 半写残片写入 deltas/
        let deltas_dir = sync_dir.join("deltas");
        fs::create_dir_all(&deltas_dir).unwrap();
        fs::write(deltas_dir.join("peer_b__0000000000000001.avdelta"), b"{\"truncated_half_write").unwrap();
        fs::write(deltas_dir.join("peer_b__0000000000000002.avdelta.tmp"), b"uploading...").unwrap();

        // 3) 扫描同步体面跳过残片且不崩溃
        let scan = scan_and_apply(&env).expect("scan_and_apply must not crash on partial fragments");
        assert_eq!(scan.applied_ops, 0);

        // 4) 状态探测准确识别 partial_fragments_waiting 与残片计数
        let status = cloud_dir_sync_status(&env).expect("cloud_dir_sync_status");
        assert_eq!(status.health_state, "partial_fragments_waiting");
        assert_eq!(status.skipped_partial_count, 2);
        assert!(status.human_notice.is_some());

        // 5) 模拟云盘目录离线
        let _ = fs::remove_dir_all(&sync_dir);
        let offline = cloud_dir_sync_status(&env).expect("offline status");
        assert_eq!(offline.health_state, "dir_offline");

        let _ = fs::remove_dir_all(&root);
    }
}
