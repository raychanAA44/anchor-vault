//! `.avdelta` 加密封包、Ed25519 签名、哈希链与 `.avblob` 密文流转。
//!
//! 外部文件只暴露：
//! * `<device_id>_<seq:08>.avdelta`（头部明文 + 加密载荷）
//! * `<ciphertext_sha256>.avblob`（密文字节流摘要命名，绝不暴露 blob_id）
//!
//! 所有明文操作、冷块 ID 映射都只存在于 `.avdelta` 的加密载荷内部。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::crypto::{self, KEY_LEN};
use crate::core::storage::envelope::{base64_decode, base64_encode};
use crate::ipc::IpcError;

use super::identity::{verify_signature, DeviceIdentity};
use super::{
    blob_file_name, is_lower_hex_64, read_file_checked, write_file_atomic_checked,
    MAX_BLOB_BYTES,
};

pub(crate) const DELTA_FORMAT_VERSION: u32 = 1;
pub(crate) const HASH_DOMAIN: &str = "avdelta-hash:v1";
pub(crate) const AAD_DOMAIN: &str = "avdelta-aad:v1";
pub(crate) const SIGN_DOMAIN: &str = "avdelta-sign:v1";
pub(crate) const BLOB_AAD_PREFIX: &str = "avblob:v1:";
pub(crate) const GENESIS_HASH: &str = "genesis";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaEnvelope {
    pub format_version: u32,
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub seq_no: u64,
    pub prev_hash: String,
    pub created_at: i64,
    pub ciphertext_b64: String,
    pub delta_hash: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaPayload {
    pub format_version: u32,
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub seq_no: u64,
    pub created_at: i64,
    #[serde(default)]
    pub ops: Vec<DeltaOp>,
    #[serde(default)]
    pub blobs: Vec<BlobTransfer>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobTransfer {
    pub blob_id: String,
    pub ciphertext_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DeltaOp {
    EntityUpsert {
        snapshot: EntitySnapshot,
        base_version: u64,
        remote_updated_at: i64,
        base_fields: BTreeMap<String, Value>,
        changed_fields: Vec<String>,
    },
    EntityTombstone {
        entity_id: String,
        entity_type: String,
        display_name: String,
        base_version: u64,
        remote_updated_at: i64,
        base_fields: BTreeMap<String, Value>,
    },
    EdgeUpsert {
        snapshot: EdgeSnapshot,
        base_version: u64,
        remote_updated_at: i64,
        base_fields: BTreeMap<String, Value>,
        changed_fields: Vec<String>,
    },
    EdgeDelete {
        edge_id: String,
        base_version: u64,
        remote_updated_at: i64,
        base_fields: BTreeMap<String, Value>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitySnapshot {
    pub id: String,
    pub entity_type: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    pub status: String,
    pub attributes: Value,
    pub risk_propagation: Value,
    pub tags: Value,
    #[serde(default)]
    pub group_ids: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<i64>,
}

impl EntitySnapshot {
    pub(crate) fn fields(&self) -> BTreeMap<String, Value> {
        let value = serde_json::to_value(self).unwrap_or(Value::Null);
        let mut fields = super::flatten_json_object(&value);
        fields.remove("id");
        fields
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeSnapshot {
    pub id: String,
    pub from_entity_id: String,
    pub to_entity_id: String,
    pub relation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
    pub metadata: Value,
    pub risk_propagation: Value,
    pub created_at: i64,
}

impl EdgeSnapshot {
    pub(crate) fn fields(&self) -> BTreeMap<String, Value> {
        let value = serde_json::to_value(self).unwrap_or(Value::Null);
        let mut fields = super::flatten_json_object(&value);
        fields.remove("id");
        fields
    }
}

pub(crate) fn canonical_hash_header(envelope: &DeltaEnvelope) -> String {
    format!(
        "{HASH_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        envelope.format_version,
        envelope.vault_id,
        envelope.device_id,
        envelope.device_name,
        envelope.public_key_b64,
        envelope.seq_no,
        envelope.prev_hash,
        envelope.created_at
    )
}

pub(crate) fn compute_delta_hash(envelope: &DeltaEnvelope) -> Result<String, IpcError> {
    let ciphertext = base64_decode(&envelope.ciphertext_b64)
        .map_err(|_| IpcError::validation_failed("delta 密文 base64 非法"))?;
    let mut bytes = canonical_hash_header(envelope).into_bytes();
    bytes.extend_from_slice(&ciphertext);
    Ok(crypto::sha256_hex(&bytes))
}

pub(crate) fn aad_string(
    vault_id: &str,
    device_id: &str,
    seq_no: u64,
    prev_hash: &str,
) -> String {
    format!("{AAD_DOMAIN}\n{vault_id}\n{device_id}\n{seq_no}\n{prev_hash}")
}

pub(crate) fn signature_message(
    vault_id: &str,
    device_id: &str,
    seq_no: u64,
    prev_hash: &str,
    delta_hash: &str,
) -> String {
    format!("{SIGN_DOMAIN}\n{vault_id}\n{device_id}\n{seq_no}\n{prev_hash}\n{delta_hash}")
}

pub(crate) fn build_delta_envelope(
    sync_key: &[u8; KEY_LEN],
    seq_no: u64,
    prev_hash: &str,
    created_at: i64,
    payload: &DeltaPayload,
    identity: &DeviceIdentity,
) -> Result<DeltaEnvelope, IpcError> {
    if seq_no < 1 {
        return Err(IpcError::invalid_argument("delta 序号必须从 1 开始"));
    }
    let plaintext = serde_json::to_vec(payload)
        .map_err(|err| IpcError::storage(format!("序列化 delta 载荷失败: {err}")))?;
    let aad = aad_string(
        &payload.vault_id,
        &payload.device_id,
        seq_no,
        prev_hash,
    );
    let ciphertext = crypto::seal(sync_key, aad.as_bytes(), &plaintext)
        .map_err(|err| IpcError::storage(format!("加密 delta 载荷失败: {err}")))?;
    let mut envelope = DeltaEnvelope {
        format_version: DELTA_FORMAT_VERSION,
        vault_id: payload.vault_id.clone(),
        device_id: payload.device_id.clone(),
        device_name: payload.device_name.clone(),
        public_key_b64: identity.public_key_b64.clone(),
        seq_no,
        prev_hash: prev_hash.to_string(),
        created_at,
        ciphertext_b64: base64_encode(&ciphertext),
        delta_hash: String::new(),
        signature_b64: String::new(),
    };
    envelope.delta_hash = compute_delta_hash(&envelope)?;
    let message = signature_message(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
        &envelope.delta_hash,
    );
    envelope.signature_b64 = base64_encode(&identity.sign(message.as_bytes())?);
    Ok(envelope)
}

/// 仅校验自洽性（格式、vault/device/seq、公钥、delta_hash 与签名），不要求
/// 前驱哈希匹配、也不解密载荷。用于乱序待决入队与重复重放判定。
pub(crate) fn verify_envelope_self(
    envelope: &DeltaEnvelope,
    vault_id: &str,
    device_id: &str,
    seq_no: u64,
    public_key_b64: &str,
) -> Result<(), IpcError> {
    if envelope.format_version != DELTA_FORMAT_VERSION {
        return Err(IpcError::validation_failed("不支持的 delta 格式版本"));
    }
    if envelope.vault_id != vault_id
        || envelope.device_id != device_id
        || envelope.seq_no != seq_no
    {
        return Err(IpcError::validation_failed("delta 头部身份/序号不匹配"));
    }
    if envelope.public_key_b64 != public_key_b64 {
        return Err(IpcError::validation_failed("delta 公钥与已信任 peer 不一致"));
    }
    let recomputed = compute_delta_hash(envelope)?;
    if recomputed != envelope.delta_hash {
        return Err(IpcError::validation_failed("delta_hash 与头部/密文不一致"));
    }
    let message = signature_message(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
        &envelope.delta_hash,
    );
    verify_signature(
        &envelope.public_key_b64,
        message.as_bytes(),
        &envelope.signature_b64,
    )
}

/// 校验头部、哈希链、签名与 AAD，并返回解密后的内部载荷。
pub(crate) fn open_verified_delta(
    envelope: &DeltaEnvelope,
    sync_key: &[u8; KEY_LEN],
    vault_id: &str,
    device_id: &str,
    seq_no: u64,
    expected_prev_hash: &str,
    public_key_b64: &str,
) -> Result<DeltaPayload, IpcError> {
    if envelope.format_version != DELTA_FORMAT_VERSION {
        return Err(IpcError::validation_failed("不支持的 delta 格式版本"));
    }
    if envelope.vault_id != vault_id {
        return Err(IpcError::validation_failed("delta 的 vault_id 不匹配"));
    }
    if envelope.device_id != device_id {
        return Err(IpcError::validation_failed("delta 的 device_id 不匹配"));
    }
    if envelope.seq_no != seq_no {
        return Err(IpcError::validation_failed("delta 的 seq_no 不匹配"));
    }
    if envelope.prev_hash != expected_prev_hash {
        return Err(IpcError::conflict("delta 哈希链前驱不匹配"));
    }
    if envelope.public_key_b64 != public_key_b64 {
        return Err(IpcError::validation_failed("delta 公钥与已信任 peer 不一致"));
    }
    let recomputed = compute_delta_hash(envelope)?;
    if recomputed != envelope.delta_hash {
        return Err(IpcError::validation_failed("delta_hash 与头部/密文不一致"));
    }
    let message = signature_message(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
        &envelope.delta_hash,
    );
    verify_signature(
        &envelope.public_key_b64,
        message.as_bytes(),
        &envelope.signature_b64,
    )?;

    let ciphertext = base64_decode(&envelope.ciphertext_b64)
        .map_err(|_| IpcError::validation_failed("delta 密文 base64 非法"))?;
    let aad = aad_string(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
    );
    let plaintext = Zeroizing::new(
        crypto::open(sync_key, aad.as_bytes(), &ciphertext)
            .map_err(|_| IpcError::validation_failed("delta 载荷解密失败"))?,
    );
    let payload: DeltaPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| IpcError::validation_failed("delta 载荷 JSON 损坏"))?;
    if payload.format_version != DELTA_FORMAT_VERSION
        || payload.vault_id != vault_id
        || payload.device_id != device_id
        || payload.seq_no != seq_no
    {
        return Err(IpcError::validation_failed("delta 内部载荷与头部不一致"));
    }
    Ok(payload)
}

pub(crate) fn seal_blob(
    sync_key: &[u8; KEY_LEN],
    blob_id: &str,
    plaintext: &[u8],
) -> Result<(String, Vec<u8>), IpcError> {
    if !is_lower_hex_64(blob_id) {
        return Err(IpcError::invalid_argument("冷块 ID 必须是 64 位小写 hex"));
    }
    let aad = format!("{BLOB_AAD_PREFIX}{blob_id}");
    let sealed = crypto::seal(sync_key, aad.as_bytes(), plaintext)
        .map_err(|err| IpcError::storage(format!("加密同步冷块失败: {err}")))?;
    Ok((crypto::sha256_hex(&sealed), sealed))
}

pub(crate) fn open_blob(
    sync_key: &[u8; KEY_LEN],
    blob_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let aad = format!("{BLOB_AAD_PREFIX}{blob_id}");
    let plaintext = Zeroizing::new(
        crypto::open(sync_key, aad.as_bytes(), sealed)
            .map_err(|_| IpcError::validation_failed("同步冷块解密失败"))?,
    );
    if crypto::sha256_hex(&plaintext) != blob_id {
        return Err(IpcError::validation_failed(
            "同步冷块明文 SHA-256 与 blob_id 不一致",
        ));
    }
    Ok(plaintext)
}

pub(crate) fn write_blob_ciphertext(
    blobs_dir: &Path,
    ciphertext_sha256: &str,
    bytes: &[u8],
) -> Result<PathBuf, IpcError> {
    let file_name = blob_file_name(ciphertext_sha256)?;
    let path = blobs_dir.join(file_name);
    if let Ok(existing) = read_file_checked(&path, MAX_BLOB_BYTES) {
        if crypto::sha256_hex(&existing) == ciphertext_sha256 {
            return Ok(path);
        }
    }
    write_file_atomic_checked(&path, bytes)?;
    Ok(path)
}

pub(crate) fn read_blob_ciphertext(
    sync_key: &[u8; KEY_LEN],
    blobs_dir: &Path,
    blob_id: &str,
    ciphertext_sha256: &str,
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    if !is_lower_hex_64(blob_id) || !is_lower_hex_64(ciphertext_sha256) {
        return Err(IpcError::invalid_argument("同步冷块映射摘要非法"));
    }
    let file_name = blob_file_name(ciphertext_sha256)?;
    let path = blobs_dir.join(file_name);
    let bytes = read_file_checked(&path, MAX_BLOB_BYTES)?;
    if crypto::sha256_hex(&bytes) != ciphertext_sha256 {
        return Err(IpcError::validation_failed(
            "同步冷块密文 SHA-256 与文件名不一致",
        ));
    }
    open_blob(sync_key, blob_id, &bytes)
}

/// 仅用于测试：在篡改头部字段后重新计算哈希与签名。
#[cfg(test)]
pub(crate) fn resign_envelope(
    envelope: &mut DeltaEnvelope,
    identity: &DeviceIdentity,
) -> Result<(), IpcError> {
    envelope.delta_hash = compute_delta_hash(envelope)?;
    let message = signature_message(
        &envelope.vault_id,
        &envelope.device_id,
        envelope.seq_no,
        &envelope.prev_hash,
        &envelope.delta_hash,
    );
    envelope.signature_b64 = base64_encode(&identity.sign(message.as_bytes())?);
    Ok(())
}
