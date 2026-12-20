//! Wave R3-3 · 局域网离线扫码配对协议（短期一次性令牌 + Ed25519 公钥指纹人工核对）。
//!
//! 安全红线：
//! * 纯离线令牌与公钥指纹握手状态机，**零网络套接字、零监听端口**；
//! * 256-bit 随机 `pair_token`，硬 TTL（默认 180s，上限 300s），单次消费即失效，彻底防截屏重放；
//! * 配对 URI（`anchor-pair://v1?...`）仅包含配对令牌、本机 `device_id`、本机 Ed25519 公钥及指纹、
//!   设备名与过期时间戳，**绝对禁止**包含主口令、`MasterKey`、`db_key`、`cold_root_key`、`sync_key` 或 `autofill_key`；
//! * 仅在对端 Ed25519 公钥格式合法且人工核对指纹精确匹配后，才将对端写入 `sync_peers` 并标记 `trusted = true`。

use std::sync::{Mutex, OnceLock};

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::crypto;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::base64_decode;
use crate::core::storage::sqlcipher::repo::sync_peers as peer_repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::core::sync::identity::{self, META_CONFIG_JSON};
use crate::ipc::{
    ConfirmLanPairRequest, IpcError, LanPairSessionDto, SyncConfigDto, SyncPeerDto,
};

pub const DEFAULT_PAIR_TTL_SECS: u64 = 180;
pub const MIN_PAIR_TTL_SECS: u64 = 30;
pub const MAX_PAIR_TTL_SECS: u64 = 300;
const MAX_ACTIVE_SESSIONS: usize = 16;

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
struct ActivePairSession {
    pair_token: String,
    vault_id: String,
    local_device_id: String,
    expires_at_ms: i64,
    consumed: bool,
}

#[derive(Default)]
pub struct LanPairRegistry {
    sessions: Mutex<Vec<ActivePairSession>>,
}

static GLOBAL_PAIR_REGISTRY: OnceLock<LanPairRegistry> = OnceLock::new();

pub fn global_registry() -> &'static LanPairRegistry {
    GLOBAL_PAIR_REGISTRY.get_or_init(LanPairRegistry::default)
}

/// 校验并解码 32 字节 Ed25519 公钥（拒绝非法 base64、非 32 字节或无效曲线点）。
pub fn validate_ed25519_public_key_b64(public_key_b64: &str) -> Result<[u8; 32], IpcError> {
    let trimmed = public_key_b64.trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("Ed25519 公钥不能为空"));
    }
    let decoded = base64_decode(trimmed)
        .map_err(|_| IpcError::invalid_argument("Ed25519 公钥 Base64 编码非法"))?;
    let bytes: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| IpcError::invalid_argument("Ed25519 公钥长度必须为 32 字节"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| IpcError::invalid_argument("Ed25519 公钥曲线点校验失败"))?;
    Ok(bytes)
}

/// 计算 Ed25519 公钥的人类可核对 SHA-256 指纹（`A1B2-C3D4-E5F6-7890`）。
pub fn compute_pubkey_fingerprint(public_key_b64: &str) -> Result<String, IpcError> {
    let bytes = validate_ed25519_public_key_b64(public_key_b64)?;
    let digest = Sha256::digest(bytes);
    let hex = crypto::hex_encode(&digest[..8]).to_ascii_uppercase();
    Ok(format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    ))
}

fn normalize_fingerprint(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        let keep = matches!(
            *byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
        );
        if keep {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn validate_peer_device_id(device_id: &str) -> Result<String, IpcError> {
    let trimmed = device_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IpcError::invalid_argument("对端 device_id 格式非法"));
    }
    Ok(trimmed.to_string())
}

fn read_local_device_name(db: &SqlCipherDb) -> String {
    identity::read_meta(db.conn(), META_CONFIG_JSON)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<SyncConfigDto>(&raw).ok())
        .map(|cfg| cfg.device_name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Anchor Desktop".to_string())
}

fn build_pairing_uri(
    pair_token: &str,
    device_id: &str,
    device_name: &str,
    public_key_b64: &str,
    fingerprint: &str,
    expires_at_ms: i64,
) -> String {
    format!(
        "anchor-pair://v1?t={}&d={}&fp={}&pk={}&n={}&exp={}",
        percent_encode_component(pair_token),
        percent_encode_component(device_id),
        percent_encode_component(fingerprint),
        percent_encode_component(public_key_b64),
        percent_encode_component(device_name),
        expires_at_ms
    )
}

impl LanPairRegistry {
    /// 生成短期一次性局域网配对会话。
    pub fn create_session(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        vault_id: &str,
        ttl_secs: Option<u64>,
        now_ms: i64,
    ) -> Result<LanPairSessionDto, IpcError> {
        let vault_id = vault_id.trim();
        if vault_id.is_empty() {
            return Err(IpcError::validation_failed("vault_id 不能为空"));
        }
        let ttl = ttl_secs.unwrap_or(DEFAULT_PAIR_TTL_SECS);
        if !(MIN_PAIR_TTL_SECS..=MAX_PAIR_TTL_SECS).contains(&ttl) {
            return Err(IpcError::invalid_argument(format!(
                "配对令牌 TTL 必须在 {MIN_PAIR_TTL_SECS}..={MAX_PAIR_TTL_SECS} 秒范围内"
            )));
        }

        let local = identity::ensure_device_identity(db, cold)?;
        let device_name = read_local_device_name(db);
        let fingerprint = compute_pubkey_fingerprint(&local.public_key_b64)?;

        let mut token_bytes = [0u8; 32];
        getrandom::getrandom(&mut token_bytes)
            .map_err(|err| IpcError::storage(format!("生成配对令牌随机熵失败: {err}")))?;
        let pair_token = crypto::hex_encode(&token_bytes);
        let expires_at_ms = now_ms.saturating_add((ttl as i64).saturating_mul(1000));
        let pairing_uri = build_pairing_uri(
            &pair_token,
            &local.device_id,
            &device_name,
            &local.public_key_b64,
            &fingerprint,
            expires_at_ms,
        );

        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| IpcError::storage("配对会话注册表锁已中毒"))?;
        guard.retain(|s| !s.consumed && s.expires_at_ms >= now_ms);
        if guard.len() >= MAX_ACTIVE_SESSIONS {
            let overflow = guard.len() + 1 - MAX_ACTIVE_SESSIONS;
            guard.drain(0..overflow);
        }
        guard.push(ActivePairSession {
            pair_token: pair_token.clone(),
            vault_id: vault_id.to_string(),
            local_device_id: local.device_id.clone(),
            expires_at_ms,
            consumed: false,
        });

        Ok(LanPairSessionDto {
            pair_token,
            device_id: local.device_id,
            device_name,
            public_key_b64: local.public_key_b64,
            public_key_fingerprint: fingerprint,
            pairing_uri,
            created_at_ms: now_ms,
            expires_at_ms,
            ttl_secs: ttl,
        })
    }

    /// 核对一次性令牌与对端 Ed25519 公钥指纹后，单次消费令牌并将对端写入 `sync_peers`（`trusted = true`）。
    pub fn confirm_pair(
        &self,
        db: &SqlCipherDb,
        cold: &ColdStore,
        vault_id: &str,
        request: ConfirmLanPairRequest,
        now_ms: i64,
    ) -> Result<SyncPeerDto, IpcError> {
        let vault_id = vault_id.trim();
        let token = request.pair_token.trim();
        if token.is_empty() {
            return Err(IpcError::invalid_argument("配对令牌不能为空"));
        }

        let peer_device_id = validate_peer_device_id(&request.peer_device_id)?;
        let peer_device_name = request.peer_device_name.trim().to_string();
        if peer_device_name.is_empty() || peer_device_name.chars().count() > 128 {
            return Err(IpcError::invalid_argument("对端设备名称长度非法"));
        }
        let peer_pubkey_b64 = request.peer_public_key_b64.trim().to_string();
        let expected_fp = compute_pubkey_fingerprint(&peer_pubkey_b64)?;
        let supplied_fp = normalize_fingerprint(&request.verified_fingerprint);
        if supplied_fp.is_empty() || supplied_fp != normalize_fingerprint(&expected_fp) {
            return Err(IpcError::validation_failed(
                "对端 Ed25519 公钥指纹校验不匹配，已拒绝建立信任",
            ));
        }

        let local = identity::ensure_device_identity(db, cold)?;
        if peer_device_id == local.device_id {
            return Err(IpcError::invalid_argument("不能将本机设备配对为同步对端"));
        }

        {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| IpcError::storage("配对会话注册表锁已中毒"))?;
            let Some(session) = guard
                .iter_mut()
                .find(|s| s.pair_token == token && s.vault_id == vault_id)
            else {
                return Err(IpcError::validation_failed("配对令牌无效或不存在"));
            };
            if session.consumed {
                return Err(IpcError::validation_failed("配对令牌已单次消费，禁止重放"));
            }
            if now_ms > session.expires_at_ms {
                session.consumed = true;
                return Err(IpcError::validation_failed("配对令牌已过期，请重新生成"));
            }
            if session.local_device_id != local.device_id {
                return Err(IpcError::validation_failed(
                    "本机同步身份已变更，请重新生成配对令牌",
                ));
            }
            session.consumed = true;
        }

        let inserted = peer_repo::insert_discovered_peer(
            db.conn(),
            &peer_device_id,
            &peer_device_name,
            &peer_pubkey_b64,
            now_ms,
        )?;
        if !inserted {
            peer_repo::update_peer_announcement(
                db.conn(),
                &peer_device_id,
                &peer_device_name,
                &peer_pubkey_b64,
                now_ms,
            )?;
        }
        let row = peer_repo::trust_peer(db, &peer_device_id, true, false, now_ms)?;
        Ok(SyncPeerDto {
            device_id: row.device_id,
            device_name: row.device_name,
            public_key_b64: row.public_key_b64,
            trusted: row.trusted,
            last_verified_seq: row.last_verified_seq,
            last_verified_hash: row.last_verified_hash,
            fork_quarantined: row.fork_quarantined,
            pending_count: row.pending_count,
            updated_at: row.updated_at,
        })
    }

    /// 锁屏或测试重置时清空全部挂起配对会话。
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.clear();
        }
    }
}

pub fn create_lan_pair_session(
    db: &SqlCipherDb,
    cold: &ColdStore,
    vault_id: &str,
    ttl_secs: Option<u64>,
    now_ms: i64,
) -> Result<LanPairSessionDto, IpcError> {
    global_registry().create_session(db, cold, vault_id, ttl_secs, now_ms)
}

pub fn confirm_lan_pair(
    db: &SqlCipherDb,
    cold: &ColdStore,
    vault_id: &str,
    request: ConfirmLanPairRequest,
    now_ms: i64,
) -> Result<SyncPeerDto, IpcError> {
    global_registry().confirm_pair(db, cold, vault_id, request, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::VaultMasterKeys;
    use crate::core::storage::envelope::base64_encode;
    use ed25519_dalek::SigningKey;
    use std::path::PathBuf;

    #[test]
    fn p1_11_active_pair_session_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ActivePairSession>();
    }

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            let mut rnd = [0u8; 8];
            let _ = getrandom::getrandom(&mut rnd);
            let p = std::env::temp_dir().join(format!(
                "anchor_lan_pair_{tag}_{}",
                crypto::hex_encode(&rnd)
            ));
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn open_test_vault() -> (TestDir, SqlCipherDb, ColdStore) {
        let dir = TestDir::new("vault");
        let master = VaultMasterKeys::from_parts([0x11u8; 32], [0x22u8; 32]);
        let salt = [0x33u8; 16];
        let subkeys = master.derive_subkeys(&salt).expect("subkeys");
        let mut db = SqlCipherDb::open(&dir.0.join("vault.db"), subkeys.db()).expect("db");
        db.initialize().expect("init");
        let cold = ColdStore::new(dir.0.join("cold"), *subkeys.cold()).expect("cold");
        (dir, db, cold)
    }

    fn make_peer_pubkey_b64(seed: u8) -> String {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        base64_encode(signing.verifying_key().as_bytes())
    }

    #[test]
    fn lan_pair_happy_path_writes_trusted_peer_and_blocks_replay() {
        let (_dir, db, cold) = open_test_vault();
        let reg = LanPairRegistry::default();
        let vault_id = "vault-lan-pair-test-1";
        let now_ms = 1_700_000_000_000i64;

        let session = reg
            .create_session(&db, &cold, vault_id, Some(180), now_ms)
            .expect("create session");
        assert_eq!(session.ttl_secs, 180);
        assert_eq!(session.expires_at_ms, now_ms + 180_000);
        assert_eq!(session.pair_token.len(), 64);
        assert_eq!(session.public_key_fingerprint.len(), 19);

        let peer_pk = make_peer_pubkey_b64(0x7A);
        let peer_fp = compute_pubkey_fingerprint(&peer_pk).expect("peer fp");

        let peer = reg
            .confirm_pair(
                &db,
                &cold,
                vault_id,
                ConfirmLanPairRequest {
                    pair_token: session.pair_token.clone(),
                    peer_device_id: "android-pixel-9".to_string(),
                    peer_device_name: "Pixel 9".to_string(),
                    peer_public_key_b64: peer_pk.clone(),
                    verified_fingerprint: peer_fp.to_ascii_lowercase().replace('-', " "),
                },
                now_ms + 5_000,
            )
            .expect("confirm pair");

        assert_eq!(peer.device_id, "android-pixel-9");
        assert_eq!(peer.device_name, "Pixel 9");
        assert!(peer.trusted);

        let stored = peer_repo::get_peer(&db, "android-pixel-9")
            .expect("get peer")
            .expect("peer exists");
        assert!(stored.trusted);
        assert_eq!(stored.public_key_b64, peer_pk);

        // 重放同一一次性令牌必须拒绝
        let replay = reg.confirm_pair(
            &db,
            &cold,
            vault_id,
            ConfirmLanPairRequest {
                pair_token: session.pair_token,
                peer_device_id: "android-pixel-9".to_string(),
                peer_device_name: "Pixel 9".to_string(),
                peer_public_key_b64: peer_pk,
                verified_fingerprint: peer_fp,
            },
            now_ms + 6_000,
        );
        assert!(replay.is_err());
        assert!(replay.unwrap_err().message.contains("重放"));
    }

    #[test]
    fn lan_pair_rejects_expired_token_and_out_of_range_ttl() {
        let (_dir, db, cold) = open_test_vault();
        let reg = LanPairRegistry::default();
        let vault_id = "vault-lan-pair-test-2";
        let now_ms = 1_700_000_000_000i64;

        assert!(reg
            .create_session(&db, &cold, vault_id, Some(301), now_ms)
            .is_err());
        assert!(reg
            .create_session(&db, &cold, vault_id, Some(10), now_ms)
            .is_err());

        let session = reg
            .create_session(&db, &cold, vault_id, Some(60), now_ms)
            .expect("create session");
        let peer_pk = make_peer_pubkey_b64(0x5B);
        let peer_fp = compute_pubkey_fingerprint(&peer_pk).expect("peer fp");

        let expired = reg.confirm_pair(
            &db,
            &cold,
            vault_id,
            ConfirmLanPairRequest {
                pair_token: session.pair_token,
                peer_device_id: "ios-iphone-16".to_string(),
                peer_device_name: "iPhone 16".to_string(),
                peer_public_key_b64: peer_pk,
                verified_fingerprint: peer_fp,
            },
            now_ms + 61_000,
        );
        assert!(expired.is_err());
        assert!(expired.unwrap_err().message.contains("过期"));
        assert!(peer_repo::list_peers(&db).expect("peers").is_empty());
    }

    #[test]
    fn lan_pair_rejects_fingerprint_mismatch_and_invalid_pubkey() {
        let (_dir, db, cold) = open_test_vault();
        let reg = LanPairRegistry::default();
        let vault_id = "vault-lan-pair-test-3";
        let now_ms = 1_700_000_000_000i64;

        let session = reg
            .create_session(&db, &cold, vault_id, None, now_ms)
            .expect("create session");
        let peer_pk = make_peer_pubkey_b64(0x9C);

        let mismatch = reg.confirm_pair(
            &db,
            &cold,
            vault_id,
            ConfirmLanPairRequest {
                pair_token: session.pair_token.clone(),
                peer_device_id: "macbook-pro".to_string(),
                peer_device_name: "MacBook Pro".to_string(),
                peer_public_key_b64: peer_pk,
                verified_fingerprint: "0000-0000-0000-0000".to_string(),
            },
            now_ms + 1_000,
        );
        assert!(mismatch.is_err());
        assert!(mismatch.unwrap_err().message.contains("指纹"));
        assert!(peer_repo::list_peers(&db).expect("peers").is_empty());

        let bad_pk = reg.confirm_pair(
            &db,
            &cold,
            vault_id,
            ConfirmLanPairRequest {
                pair_token: session.pair_token,
                peer_device_id: "macbook-pro".to_string(),
                peer_device_name: "MacBook Pro".to_string(),
                peer_public_key_b64: "not-valid-base64!!!".to_string(),
                verified_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_string(),
            },
            now_ms + 2_000,
        );
        assert!(bad_pk.is_err());
    }

    #[test]
    fn lan_pair_uri_contains_zero_secret_material() {
        let (_dir, db, cold) = open_test_vault();
        let reg = LanPairRegistry::default();
        let session = reg
            .create_session(&db, &cold, "vault-lan-pair-test-4", None, 1_700_000_000_000)
            .expect("create session");

        assert!(session.pairing_uri.starts_with("anchor-pair://v1?"));
        let lower = session.pairing_uri.to_ascii_lowercase();
        for forbidden in [
            "password",
            "passphrase",
            "masterkey",
            "master_key",
            "db_key",
            "cold_root_key",
            "sync_key",
            "autofill_key",
            "mnemonic",
        ] {
            assert!(
                !lower.contains(forbidden),
                "pairing_uri 不得包含敏感字段 {forbidden}"
            );
        }
    }
}
