//! 设备级 Ed25519 身份与 `.avbackup` 重铸联动。
//!
//! 私钥仅以 32 字节种子形式保存到 `ColdStore`，SQLCipher 的 `_meta` 中只保留
//! 冷块 ID、公钥与设备标识。每次使用身份前都会对比 `_meta.device_id` 与
//! `_meta.sync_identity_device_id`，一旦发现 `.avbackup` 恢复导致设备 ID
//! 重铸，立即派生全新密钥对并重置本机导出序号与验证游标，确保双设备永不
//! 发生 `(device_id, seq_no)` 碰撞。

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::{Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::core::crypto;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{base64_decode, base64_encode};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{IpcError, SyncConfigDto};

use super::generate_uuid_v4;

pub(crate) const META_DEVICE_ID: &str = "device_id";
pub(crate) const META_IDENTITY_DEVICE_ID: &str = "sync_identity_device_id";
pub(crate) const META_KEY_BLOB_ID: &str = "sync_ed25519_key_blob_id";
pub(crate) const META_PUBKEY_B64: &str = "sync_ed25519_pubkey_b64";
pub(crate) const META_CONFIG_JSON: &str = "sync_config_json";
pub(crate) const META_EXPORT_STATE_JSON: &str = "sync_export_state_json";
pub(crate) const META_VERIFIED_HISTORY_JSON: &str = "sync_verified_history_json";

pub(crate) struct DeviceIdentity {
    pub device_id: String,
    pub public_key_b64: String,
    seed: Zeroizing<[u8; crypto::KEY_LEN]>,
}

impl DeviceIdentity {
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; 64], IpcError> {
        let signing = SigningKey::from_bytes(&self.seed);
        Ok(signing.sign(message).to_bytes())
    }
}

pub(crate) fn read_meta(conn: &Connection, key: &str) -> Result<Option<String>, IpcError> {
    conn.query_row(
        "SELECT value FROM _meta WHERE key = ?1;",
        [key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|err| IpcError::storage(format!("读取 _meta.{key} 失败: {err}")))
}

pub(crate) fn upsert_meta(conn: &Connection, key: &str, value: &str) -> Result<(), IpcError> {
    conn.execute(
        "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        [key, value],
    )
    .map_err(|err| IpcError::storage(format!("写入 _meta.{key} 失败: {err}")))?;
    Ok(())
}

pub(crate) fn delete_meta(conn: &Connection, key: &str) -> Result<(), IpcError> {
    conn.execute("DELETE FROM _meta WHERE key = ?1;", [key])
        .map_err(|err| IpcError::storage(format!("删除 _meta.{key} 失败: {err}")))?;
    Ok(())
}

/// 读取或惰性创建设备身份；检测到 `device_id` 重铸时自动轮换密钥并重置游标。
pub(crate) fn ensure_device_identity(
    db: &SqlCipherDb,
    cold: &ColdStore,
) -> Result<DeviceIdentity, IpcError> {
    let device_id = match read_meta(db.conn(), META_DEVICE_ID)? {
        Some(value) if !value.trim().is_empty() => value,
        _ => {
            let generated = generate_uuid_v4()?;
            upsert_meta(db.conn(), META_DEVICE_ID, &generated)?;
            generated
        }
    };
    let identity_device = read_meta(db.conn(), META_IDENTITY_DEVICE_ID)?;
    if identity_device.as_deref() != Some(device_id.as_str()) {
        return rotate_identity(db, cold, &device_id);
    }

    let key_blob_id = read_meta(db.conn(), META_KEY_BLOB_ID)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| IpcError::storage("同步身份缺少 Ed25519 冷块指针"))?;
    let stored_public_key = read_meta(db.conn(), META_PUBKEY_B64)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| IpcError::storage("同步身份缺少 Ed25519 公钥"))?;
    let raw = Zeroizing::new(
        cold.get(&key_blob_id)
            .map_err(|err| IpcError::storage(format!("读取同步身份冷块失败: {err}")))?,
    );
    if raw.len() != crypto::KEY_LEN {
        return Err(IpcError::storage("同步身份冷块长度非法"));
    }
    let mut seed = Zeroizing::new([0u8; crypto::KEY_LEN]);
    seed.copy_from_slice(&raw);
    let signing = SigningKey::from_bytes(&seed);
    let derived_public_key = base64_encode(signing.verifying_key().as_bytes());
    if derived_public_key != stored_public_key {
        return Err(IpcError::storage(
            "同步身份公钥与私钥冷块不匹配，拒绝继续使用",
        ));
    }
    Ok(DeviceIdentity {
        device_id,
        public_key_b64: stored_public_key,
        seed,
    })
}

fn rotate_identity(
    db: &SqlCipherDb,
    cold: &ColdStore,
    device_id: &str,
) -> Result<DeviceIdentity, IpcError> {
    let mut seed = Zeroizing::new([0u8; crypto::KEY_LEN]);
    getrandom::getrandom(&mut *seed)
        .map_err(|err| IpcError::storage(format!("Ed25519 私钥随机源不可用: {err}")))?;
    let signing = SigningKey::from_bytes(&seed);
    let public_key_b64 = base64_encode(signing.verifying_key().as_bytes());
    let blob = cold
        .put(&seed[..], None)
        .map_err(|err| IpcError::storage(format!("加密保存同步身份失败: {err}")))?;

    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("同步身份轮换事务开启失败: {err}")))?;
    upsert_meta(&tx, META_IDENTITY_DEVICE_ID, device_id)?;
    upsert_meta(&tx, META_KEY_BLOB_ID, &blob.blob_id)?;
    upsert_meta(&tx, META_PUBKEY_B64, &public_key_b64)?;
    delete_meta(&tx, META_EXPORT_STATE_JSON)?;
    delete_meta(&tx, META_VERIFIED_HISTORY_JSON)?;
    reset_config_cursor(&tx)?;
    tx.commit()
        .map_err(|err| IpcError::storage(format!("同步身份轮换提交失败: {err}")))?;

    Ok(DeviceIdentity {
        device_id: device_id.to_string(),
        public_key_b64,
        seed,
    })
}

/// `.avbackup` 重铸后本机序号必须从 1 重新起步，避免跨设备同号不同文。
fn reset_config_cursor(conn: &Connection) -> Result<(), IpcError> {
    let Some(raw) = read_meta(conn, META_CONFIG_JSON)? else {
        return Ok(());
    };
    let mut config: SyncConfigDto = match serde_json::from_str(&raw) {
        Ok(config) => config,
        Err(_) => {
            // 损坏的配置在身份轮换时直接清除，下一次读取会重建安全默认值。
            delete_meta(conn, META_CONFIG_JSON)?;
            return Ok(());
        }
    };
    config.last_export_seq = 0;
    config.last_sync_at_ms = None;
    let encoded = serde_json::to_string(&config)
        .map_err(|err| IpcError::storage(format!("序列化同步配置失败: {err}")))?;
    upsert_meta(conn, META_CONFIG_JSON, &encoded)
}

pub(crate) fn verify_signature(
    public_key_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), IpcError> {
    let key_bytes = base64_decode(public_key_b64)
        .map_err(|_| IpcError::validation_failed("Ed25519 公钥 base64 非法"))?;
    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| IpcError::validation_failed("Ed25519 公钥长度非法"))?;
    let verifying = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| IpcError::validation_failed("Ed25519 公钥无效"))?;
    let signature_bytes = base64_decode(signature_b64)
        .map_err(|_| IpcError::validation_failed("Ed25519 签名 base64 非法"))?;
    let signature_bytes: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| IpcError::validation_failed("Ed25519 签名长度非法"))?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying
        .verify_strict(message, &signature)
        .map_err(|_| IpcError::validation_failed("Ed25519 签名校验失败"))
}
