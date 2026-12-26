//! 零网络伴生浏览器扩展 Native Messaging 宿主帧处理器（Wave R2 · Slice R2-4）。
//!
//! 协议契约（与 `packages/browser-bridge/src/protocol.js` 100% 同构）：
//! * 传输帧：`[len: u32 LE][UTF-8 JSON payload]`，单帧硬上限 `MAX_NATIVE_FRAME_BYTES = 65_536`（64 KiB）；
//! * 白名单指令：仅允许 `ping`、`query_domain`、`request_fill` 三类只读/用户显式点击单次填充操作；
//! * 安全门禁：
//!   - 锁屏态：`query_domain` 与 `request_fill` 必返 `IpcErrorCode::CryptoLocked`；
//!   - `full` 全防窥态：`request_fill` 必返 `IpcErrorCode::ValidationFailed` + `detail: PRIVACY_MASK_BLOCKED`；
//!   - 严禁写库、严禁绕过 `staging_proposals`、严禁读取浏览器 Cookies 或调用 DPAPI；
//!   - 全部未知或写入类指令一律返回 `IpcErrorCode::Forbidden`；
//!   - 零网络套接字（ADV-01）。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::entities::{EntityAttributes, UsageAction, UsageContext, UsageKind};
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{IpcError, IpcErrorCode, RecordUsageEventRequest};
use crate::runtime::VaultRuntime;

/// Native Messaging 单帧负载硬上限（64 KiB，远低于浏览器 1 MiB 上限）。
pub const MAX_NATIVE_FRAME_BYTES: usize = 65_536;

/// Native Messaging 协议版本号。
pub const NATIVE_PROTOCOL_VERSION: u8 = 1;

/// 桥接配对挑战随机数长度（256-bit）。
pub const AUTH_NONCE_BYTES: usize = 32;

/// `page_probe` -> `request_fill` 一次性防重放窗口（60s）。
pub const FILL_NONCE_TTL_MS: i64 = 60_000;

/// 未完成配对认证的敏感指令统一拒绝 detail（Fail-Closed）。
pub const NATIVE_BRIDGE_UNAUTHENTICATED_DETAIL: &str = "NATIVE_BRIDGE_UNAUTHENTICATED";

const MAX_PAGE_PROBES: usize = 256;

struct PendingChallenge {
    nonce: Zeroizing<[u8; AUTH_NONCE_BYTES]>,
    ephemeral_secret: Zeroizing<[u8; 32]>,
    public_key_hex: String,
}

struct E2eState {
    key: Zeroizing<[u8; 32]>,
    client_id: String,
    next_seq: u64,
    last_incoming_seq: u64,
}

struct SessionCore {
    authenticated: AtomicBool,
    pending: Mutex<Option<PendingChallenge>>,
    e2e: Mutex<Option<E2eState>>,
}

impl SessionCore {
    fn revoke(&self) {
        self.authenticated.store(false, Ordering::SeqCst);
        self.revoke_e2e_and_challenge();
    }

    fn revoke_e2e_and_challenge(&self) {
        if let Ok(mut guard) = self.pending.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.e2e.lock() {
            *guard = None;
        }
    }
}

static ACTIVE_SESSIONS: OnceLock<Mutex<Vec<Weak<SessionCore>>>> = OnceLock::new();

fn active_sessions() -> &'static Mutex<Vec<Weak<SessionCore>>> {
    ACTIVE_SESSIONS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 锁屏时同步清零所有活体连接会话的 E2E 密钥与待验挑战（幂等；保留认证标志以便锁态返回 CRYPTO_LOCKED）。
pub(crate) fn on_vault_locked_sessions() {
    if let Ok(mut guard) = active_sessions().lock() {
        guard.retain(|weak| {
            if let Some(core) = weak.upgrade() {
                core.revoke_e2e_and_challenge();
                true
            } else {
                false
            }
        });
    }
    if let Ok(mut probes) = page_probe_store().lock() {
        probes.clear();
    }
}

/// 每条连接 / stdio 会话独立的认证状态：默认未认证（Fail-Closed）。
pub struct NativeBridgeSession {
    core: Arc<SessionCore>,
}

impl Default for NativeBridgeSession {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeBridgeSession {
    pub fn new() -> Self {
        let core = Arc::new(SessionCore {
            authenticated: AtomicBool::new(false),
            pending: Mutex::new(None),
            e2e: Mutex::new(None),
        });
        if let Ok(mut guard) = active_sessions().lock() {
            guard.retain(|weak| weak.strong_count() > 0);
            guard.push(Arc::downgrade(&core));
        }
        Self { core }
    }

    pub fn is_authenticated(&self) -> bool {
        self.core.authenticated.load(Ordering::SeqCst)
    }

    /// 清除认证态、待验挑战与 E2E 会话密钥（`Zeroizing` 立即清零）。
    pub fn revoke(&self) {
        self.core.revoke();
    }

    fn revoke_e2e_key(&self) {
        if let Ok(mut guard) = self.core.e2e.lock() {
            *guard = None;
        }
    }

    fn issue_challenge(&self) -> Result<(String, String), IpcError> {
        let nonce = crate::core::crypto::random_bytes::<AUTH_NONCE_BYTES>()
            .map_err(|e| IpcError::storage(format!("生成桥接认证挑战随机数失败: {e}")))?;
        let mut ephemeral = None;
        let mut public_hex = String::new();
        for _ in 0..8 {
            let candidate = crate::core::crypto::random_bytes::<32>()
                .map_err(|e| IpcError::storage(format!("生成 ECDH 临时密钥失败: {e}")))?;
            if let Ok(secret) = p256::SecretKey::from_slice(&candidate) {
                public_hex = crate::core::crypto::hex_encode(
                    secret.public_key().to_encoded_point(false).as_bytes(),
                );
                ephemeral = Some(Zeroizing::new(candidate));
                break;
            }
        }
        let Some(ephemeral_secret) = ephemeral else {
            return Err(IpcError::storage("生成 ECDH 临时密钥失败"));
        };
        let nonce_hex = crate::core::crypto::hex_encode(&nonce);
        let mut guard = self
            .core
            .pending
            .lock()
            .map_err(|_| IpcError::storage("桥接认证挑战锁已中毒"))?;
        *guard = Some(PendingChallenge {
            nonce: Zeroizing::new(nonce),
            ephemeral_secret,
            public_key_hex: public_hex.clone(),
        });
        Ok((nonce_hex, public_hex))
    }

    fn pending_epk_for(&self, nonce_hex: &str) -> Option<String> {
        let guard = self.core.pending.lock().ok()?;
        let pending = guard.as_ref()?;
        if crate::core::crypto::hex_encode(&pending.nonce[..]) == nonce_hex {
            Some(pending.public_key_hex.clone())
        } else {
            None
        }
    }

    /// 校验 `HMAC-SHA256(bridge_pair_secret, nonce_hex)` 并可选协商一次性 ECDH 会话密钥。
    /// 无论成败立即销毁挑战防重放；E2E 失败时不置认证态（Fail-Closed）。
    fn verify_proof_and_e2e(
        &self,
        proof_hex: &str,
        secret: &[u8; 32],
        client_epk: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<(), IpcError> {
        let pending = match self.core.pending.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => return Err(auth_failed_error()),
        };
        let Some(pending) = pending else {
            return Err(auth_failed_error());
        };
        let nonce_hex = crate::core::crypto::hex_encode(&pending.nonce[..]);
        let expected = crate::core::crypto::hmac_sha256(secret, nonce_hex.as_bytes());
        let expected_hex = crate::core::crypto::hex_encode(&expected);
        if !constant_time_eq(proof_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(auth_failed_error());
        }
        if let Some(peer_epk) = client_epk {
            let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 128)
            else {
                return Err(e2e_failed_error());
            };
            let key = derive_e2e_session_key(
                &pending.ephemeral_secret,
                &pending.public_key_hex,
                &nonce_hex,
                peer_epk,
            )?;
            let mut e2e = self
                .core
                .e2e
                .lock()
                .map_err(|_| e2e_failed_error())?;
            *e2e = Some(E2eState {
                key: Zeroizing::new(key),
                client_id: cid.to_string(),
                next_seq: 1,
                last_incoming_seq: 0,
            });
        }
        self.core.authenticated.store(true, Ordering::SeqCst);
        Ok(())
    }

    #[cfg(test)]
    fn has_e2e_key(&self) -> bool {
        self.core
            .e2e
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// 加密敏感填充响应载荷（AES-256-GCM，AAD 绑定 client_id / op / 单调 seq）。
    fn seal_wire(
        &self,
        op: &str,
        plaintext: &[u8],
    ) -> Result<NativeEncryptedPayload, IpcError> {
        let mut guard = self
            .core
            .e2e
            .lock()
            .map_err(|_| IpcError::storage("E2E 会话密钥锁已中毒"))?;
        let Some(state) = guard.as_mut() else {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "E2E 会话密钥不存在，拒绝明文下发".to_string(),
                detail: Some("NATIVE_BRIDGE_E2E_NO_KEY".to_string()),
            });
        };
        let seq = state.next_seq;
        let Some(next_seq) = seq.checked_add(1) else {
            *guard = None;
            self.core.authenticated.store(false, Ordering::SeqCst);
            return Err(replay_or_tamper_error());
        };
        let nonce = crate::core::crypto::random_bytes::<12>()
            .map_err(|e| IpcError::storage(format!("生成会话 nonce 失败: {e}")))?;
        let aad = format!("{}|{}|{}", state.client_id, op, seq);
        let (ciphertext, tag) = aes_gcm_seal(&state.key, &nonce, aad.as_bytes(), plaintext);
        let mut combined = ciphertext;
        combined.extend_from_slice(&tag);
        state.next_seq = next_seq;
        Ok(NativeEncryptedPayload {
            n: crate::core::crypto::hex_encode(&nonce),
            c: crate::core::crypto::hex_encode(&combined),
            s: seq,
        })
    }

    /// 验证并解密一条已封会话帧；重放旧 seq、乱序或密文篡改立即销毁会话密钥并返回 Forbidden。
    #[allow(dead_code)]
    fn open_encrypted_frame(
        &self,
        op: &str,
        enc: &NativeEncryptedPayload,
    ) -> Result<Vec<u8>, IpcError> {
        let mut guard = self
            .core
            .e2e
            .lock()
            .map_err(|_| replay_or_tamper_error())?;
        let opened = {
            let Some(state) = guard.as_mut() else {
                return Err(replay_or_tamper_error());
            };
            if enc.s != state.last_incoming_seq + 1 {
                None
            } else {
                let aad = format!("{}|{}|{}", state.client_id, op, enc.s);
                hex_to_bytes(&enc.n)
                    .filter(|n| n.len() == 12)
                    .and_then(|n| {
                        let mut nonce = [0u8; 12];
                        nonce.copy_from_slice(&n);
                        hex_to_bytes(&enc.c).and_then(|data| {
                            aes_gcm_open(&state.key, &nonce, aad.as_bytes(), &data).ok()
                        })
                    })
            }
        };
        match opened {
            Some(plaintext) => {
                if let Some(state) = guard.as_mut() {
                    state.last_incoming_seq = enc.s;
                }
                Ok(plaintext)
            }
            None => {
                *guard = None;
                self.core.authenticated.store(false, Ordering::SeqCst);
                Err(replay_or_tamper_error())
            }
        }
    }
}

fn auth_failed_error() -> IpcError {
    IpcError {
        code: IpcErrorCode::Forbidden,
        message: "桥接配对挑战校验失败或已重放".to_string(),
        detail: Some("NATIVE_BRIDGE_AUTH_FAILED".to_string()),
    }
}

fn e2e_failed_error() -> IpcError {
    IpcError {
        code: IpcErrorCode::Forbidden,
        message: "桥接 E2E 会话密钥协商失败，已拒绝".to_string(),
        detail: Some("NATIVE_BRIDGE_E2E_FAILED".to_string()),
    }
}

fn replay_or_tamper_error() -> IpcError {
    IpcError {
        code: IpcErrorCode::Forbidden,
        message: "重放或篡改的加密帧，已销毁会话密钥并拒绝".to_string(),
        detail: Some("NATIVE_BRIDGE_REPLAY_OR_TAMPER".to_string()),
    }
}

fn derive_e2e_session_key(
    server_secret: &[u8; 32],
    server_epk_hex: &str,
    nonce_hex: &str,
    client_epk_hex: &str,
) -> Result<[u8; 32], IpcError> {
    let peer_bytes = hex_to_bytes(client_epk_hex).ok_or_else(e2e_failed_error)?;
    let peer = p256::PublicKey::from_sec1_bytes(&peer_bytes).map_err(|_| e2e_failed_error())?;
    let secret = p256::SecretKey::from_slice(server_secret).map_err(|_| e2e_failed_error())?;
    let scalar = secret.to_nonzero_scalar();
    let shared_point =
        (p256::ProjectivePoint::from(*peer.as_affine()) * scalar.as_ref()).to_affine();
    let shared_encoded = shared_point.to_encoded_point(false);
    let shared_bytes = shared_encoded.as_bytes();
    if shared_bytes.len() != 65 {
        return Err(e2e_failed_error());
    }
    let mut key = [0u8; 32];
    let hkdf = Hkdf::<Sha256>::new(Some(nonce_hex.as_bytes()), &shared_bytes[1..33]);
    let info = format!("av-bridge-e2e-v1|{}|{}", client_epk_hex.to_ascii_lowercase(), server_epk_hex);
    hkdf.expand(info.as_bytes(), &mut key)
        .map_err(|_| e2e_failed_error())?;
    Ok(key)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEncryptedPayload {
    pub n: String,
    pub c: String,
    pub s: u64,
}

fn hex_to_bytes(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut words = [0u8; 240];
    words[..32].copy_from_slice(key);
    let rcon: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    let mut i = 8usize;
    while i < 60 {
        let mut temp = [
            words[(i - 1) * 4],
            words[(i - 1) * 4 + 1],
            words[(i - 1) * 4 + 2],
            words[(i - 1) * 4 + 3],
        ];
        if i % 8 == 0 {
            temp.rotate_left(1);
            for b in &mut temp {
                *b = AES_SBOX[*b as usize];
            }
            temp[0] ^= rcon[(i / 8) - 1];
        } else if i % 8 == 4 {
            for b in &mut temp {
                *b = AES_SBOX[*b as usize];
            }
        }
        for j in 0..4 {
            words[i * 4 + j] = words[(i - 8) * 4 + j] ^ temp[j];
        }
        i += 1;
    }
    words
}

fn aes256_encrypt_block(round_keys: &[u8; 240], block: &[u8; 16]) -> [u8; 16] {
    let mut state = *block;
    for i in 0..16 {
        state[i] ^= round_keys[i];
    }
    for round in 1..=14 {
        for b in &mut state {
            *b = AES_SBOX[*b as usize];
        }
        let t = state;
        state[1] = t[5];
        state[5] = t[9];
        state[9] = t[13];
        state[13] = t[1];
        state[2] = t[10];
        state[6] = t[14];
        state[10] = t[2];
        state[14] = t[6];
        state[3] = t[15];
        state[7] = t[3];
        state[11] = t[7];
        state[15] = t[11];
        if round != 14 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
                let xt = |x: u8| (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 };
                let (x0, x1, x2, x3) = (xt(a0), xt(a1), xt(a2), xt(a3));
                state[i] = x0 ^ x1 ^ a1 ^ a2 ^ a3;
                state[i + 1] = a0 ^ x1 ^ x2 ^ a2 ^ a3;
                state[i + 2] = a0 ^ a1 ^ x2 ^ x3 ^ a3;
                state[i + 3] = x0 ^ a0 ^ a1 ^ a2 ^ x3;
            }
        }
        for i in 0..16 {
            state[i] ^= round_keys[round * 16 + i];
        }
    }
    state
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    let r = 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
    let mut z = 0u128;
    let mut v = y;
    for i in (0..128).rev() {
        if (x >> i) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= r;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    {
        let mut absorb = |bytes: &[u8]| {
            let mut block = [0u8; 16];
            block[..bytes.len()].copy_from_slice(bytes);
            y = ghash_mul(y ^ u128::from_be_bytes(block), h);
        };
        for chunk in aad.chunks(16) {
            absorb(chunk);
        }
        for chunk in ciphertext.chunks(16) {
            absorb(chunk);
        }
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
        absorb(&lengths);
    }
    y.to_be_bytes()
}

fn gcm_keystream_xor(round_keys: &[u8; 240], nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks(16) {
        let value = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
            .wrapping_add(1);
        counter[12..].copy_from_slice(&value.to_be_bytes());
        let stream = aes256_encrypt_block(round_keys, &counter);
        for (i, byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[i]);
        }
    }
    out
}

fn gcm_tag(round_keys: &[u8; 240], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(aes256_encrypt_block(round_keys, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mask = aes256_encrypt_block(round_keys, &j0);
    let hash = ghash(h, aad, ciphertext);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = hash[i] ^ mask[i];
    }
    tag
}

fn aes_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut round_keys = aes256_expand_key(key);
    let ciphertext = gcm_keystream_xor(&round_keys, nonce, plaintext);
    let tag = gcm_tag(&round_keys, nonce, aad, &ciphertext);
    round_keys.as_mut_slice().zeroize();
    (ciphertext, tag)
}

#[allow(dead_code)]
fn aes_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, ()> {
    if sealed.len() < 16 {
        return Err(());
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let mut round_keys = aes256_expand_key(key);
    let expected = gcm_tag(&round_keys, nonce, aad, ciphertext);
    let valid = constant_time_eq(tag, &expected);
    let out = if valid {
        gcm_keystream_xor(&round_keys, nonce, ciphertext)
    } else {
        Vec::new()
    };
    round_keys.as_mut_slice().zeroize();
    if valid {
        Ok(out)
    } else {
        Err(())
    }
}

struct RecordedPageProbe {
    probe: crate::core::agentic_autofill::BrowserPageProbe,
    consumed: bool,
}

static PAGE_PROBES: OnceLock<Mutex<HashMap<String, RecordedPageProbe>>> = OnceLock::new();

fn page_probe_store() -> &'static Mutex<HashMap<String, RecordedPageProbe>> {
    PAGE_PROBES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// 记录由 `page_probe` 上报的 60s 一次性防重放探针（服务端时钟计时）。
fn record_page_probe_binding(probe: crate::core::agentic_autofill::BrowserPageProbe) {
    let now = now_ms();
    let Ok(mut store) = page_probe_store().lock() else {
        return;
    };
    store.retain(|_, entry| {
        !entry.consumed && now.saturating_sub(entry.probe.captured_at_ms) <= FILL_NONCE_TTL_MS
    });
    if store.len() >= MAX_PAGE_PROBES {
        store.clear();
    }
    store.insert(
        probe.page_nonce.clone(),
        RecordedPageProbe {
            probe,
            consumed: false,
        },
    );
}

/// 校验并一次性消费 `request_fill` 携带的 `page_nonce`（缺失/过期/重放/跨站一律拒绝）。
fn consume_fill_probe_nonce(
    page_nonce: &str,
    domain_host: &str,
) -> Result<crate::core::agentic_autofill::BrowserPageProbe, IpcError> {
    let now = now_ms();
    let mut store = page_probe_store()
        .lock()
        .map_err(|_| IpcError::storage("桥接探针表锁已中毒"))?;
    store.retain(|_, entry| {
        !entry.consumed && now.saturating_sub(entry.probe.captured_at_ms) <= FILL_NONCE_TTL_MS
    });
    let Some(entry) = store.get_mut(page_nonce) else {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "填充页面防重放令牌无效、已过期或已被消费".to_string(),
            detail: Some("NATIVE_BRIDGE_PAGE_NONCE_INVALID".to_string()),
        });
    };
    let probe = entry.probe.clone();
    entry.consumed = true;
    if !domains_match(&probe.actual_host, domain_host) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "填充页面探针域名与目标账号域名不一致".to_string(),
            detail: Some("NATIVE_BRIDGE_ORIGIN_MISMATCH".to_string()),
        });
    }
    Ok(probe)
}

fn normalize_https_origin_host(raw: &str) -> Option<String> {
    let t = raw.trim();
    let prefix = t.get(..8)?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = t[8..].trim_end_matches('/');
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('/')
    {
        return None;
    }
    let host = match rest.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => rest,
    };
    normalize_domain(host)
}

/// 常见公共后缀（含共享托管多租户边界），用于零依赖 eTLD+1 归约（与 `protocol.js` 同构）。
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "s3.amazonaws.com", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn",
    "gov.cn", "co.jp", "ne.jp", "or.jp", "com.au", "net.au", "org.au", "com.hk", "com.tw",
    "com.sg", "co.kr", "com.br", "github.io", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net",
    "cloudfront.net",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeMaskingMode {
    Full,
    Balanced,
    Off,
}

impl From<V6MaskingMode> for NativeMaskingMode {
    fn from(mode: V6MaskingMode) -> Self {
        match mode {
            V6MaskingMode::Full => Self::Full,
            V6MaskingMode::Balanced => Self::Balanced,
            V6MaskingMode::Off => Self::Off,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `query_domain` 返回的非敏感展示摘要（严禁包含密码、CVV、TOTP 等任何密料字段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAccountSummary {
    pub entity_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_l0: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_display: Option<String>,
    pub domain: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_totp: bool,
}

/// `request_fill` 返回的单次显式填充载荷（内存自动清零，Debug 全脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NativeFillPayload {
    pub entity_id: String,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for NativeFillPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeFillPayload")
            .field("entity_id", &self.entity_id)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeResponse {
    pub ok: bool,
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masking_mode: Option<NativeMaskingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<NativeAccountSummary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<NativeFillPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill: Option<crate::core::agentic_autofill::PendingBrowserFill>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl NativeResponse {
    pub fn err(op: Option<&str>, error: IpcError) -> Self {
        Self {
            ok: false,
            version: NATIVE_PROTOCOL_VERSION,
            op: op.map(ToString::to_string),
            status: None,
            message: None,
            locked: None,
            masking_mode: None,
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            nonce: None,
            error: Some(error),
        }
    }
}

/// 受锁态与全防窥门控的 Native Messaging 金库提供方抽象。
pub trait NativeMessagingVaultProvider {
    fn is_unlocked(&self) -> bool;
    fn masking_mode(&self) -> NativeMaskingMode;
    fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError>;
    fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError>;
    fn wake_desktop(&self, _reason: Option<&str>) -> Result<(), IpcError> {
        Ok(())
    }
    /// 记录非敏审计事件（沙盒空来源 / 隐藏陷阱探针拒填），默认无操作供测试桩覆写。
    fn record_autofill_blocked(&self, _domain: &str, _reason: &str) {}
    /// 当前已解锁会话中受 ColdStore 加密保护的 256-bit 桥接配对密钥（锁定/未配对返回 None）。
    fn bridge_pair_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
        None
    }
    /// 高危域填充：在桌面端排队二次确认请求；`Ok(None)` 表示无法确认（调用方必须拒绝直出密料）。
    fn request_high_risk_confirmation(
        &self,
        _entity_id: &str,
        _domain: &str,
        _probe: &crate::core::agentic_autofill::BrowserPageProbe,
    ) -> Result<Option<String>, IpcError> {
        Ok(None)
    }
    /// 高危填充判定（RD-R5.5-04 单真源）：默认走统一域名判定（基线平台政策 +
    /// 金融整词兜底，见 `agentic_autofill::is_high_risk_domain_unified`）；
    /// 绑定真实金库的提供方覆写为查库实体判定（`service_domain` / 实体类型 / 平台政策）。
    /// 默认实现保证未覆写的既有提供方继续 Fail-Closed 地走二次确认。
    fn is_high_risk_fill(&self, _entity_id: &str, domain: &str) -> bool {
        crate::core::agentic_autofill::is_high_risk_domain_unified(&extract_etld1(domain))
    }
}

/// 规范化输入域名或 URL，剥离 scheme、凭据、端口、路径、query 与 fragment。
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        &trimmed[idx + 3..]
    } else if trimmed.contains(':') && !trimmed.contains('/') {
        // 允许 host:port，拒绝 mailto:/javascript:/data: 等非 HTTP 伪协议
        let prefix = trimmed.split(':').next().unwrap_or("");
        let rest = trimmed.split(':').nth(1).unwrap_or("");
        if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) || prefix.is_empty() {
            return None;
        }
        trimmed
    } else {
        trimmed
    };

    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(host)
}

/// 从已规范化的 host 提取 eTLD+1 归约键（与 `protocol.js` 同构）。
pub fn extract_etld1(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    // S3 虚拟主机端点（s3.amazonaws.com / s3.<region> / dualstack / s3-<region> /
    // website / .com.cn 及带点桶）以完整主机为租户键，不同 bucket/region/alias 不归一为同一站；
    // 未知 amazonaws S3 形态 fail-closed 同样保留完整主机。
    let aws_root = if labels.len() >= 3
        && labels[labels.len() - 3] == "amazonaws"
        && labels[labels.len() - 2] == "com"
        && labels[labels.len() - 1] == "cn"
    {
        3
    } else if labels.len() >= 2
        && labels[labels.len() - 2] == "amazonaws"
        && labels[labels.len() - 1] == "com"
    {
        2
    } else {
        0
    };
    if aws_root > 0
        && labels[..labels.len() - aws_root]
            .iter()
            .any(|l| l.starts_with("s3"))
    {
        return host.to_string();
    }
    for suffix in MULTI_PART_PUBLIC_SUFFIXES {
        let n = suffix.matches('.').count() + 1;
        if labels.len() >= n {
            let tail = labels[labels.len() - n..].join(".");
            if tail == *suffix {
                if labels.len() == n {
                    return host.to_string();
                }
                return format!("{}.{}", labels[labels.len() - n - 1], tail);
            }
        }
    }
    if labels.len() <= 2 {
        return host.to_string();
    }
    format!(
        "{}.{}",
        labels[labels.len() - 2],
        labels[labels.len() - 1]
    )
}

/// 判断两个已规范化域名是否属于同一主机或同一 eTLD+1 站点。
pub fn domains_match(candidate_host: &str, query_host: &str) -> bool {
    candidate_host == query_host || extract_etld1(candidate_host) == extract_etld1(query_host)
}

/// 将任意可序列化消息编码为 Native Messaging 帧：`[len: u32 LE][UTF-8 JSON]`。
pub fn encode_native_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    let json_bytes = serde_json::to_vec(msg)
        .map_err(|e| IpcError::invalid_argument(format!("Native Messaging JSON 编码失败: {e}")))?;
    if json_bytes.is_empty() || json_bytes.len() > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧体超过 64 KiB 上限: {} bytes",
            json_bytes.len()
        )));
    }
    let mut frame = Vec::with_capacity(4 + json_bytes.len());
    frame.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    frame.extend_from_slice(&json_bytes);
    Ok(frame)
}

/// 解码完整 Native Messaging 帧：`[len: u32 LE][UTF-8 JSON]`，严格校验 `<= 64 KiB`。
pub fn decode_native_frame(frame: &[u8]) -> Result<serde_json::Value, IpcError> {
    if frame.len() < 5 {
        return Err(IpcError::invalid_argument("Native Messaging 帧长度不足"));
    }
    let declared = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    if frame.len() != 4 + declared {
        return Err(IpcError::invalid_argument(format!(
            "Native Messaging 帧声明长度 {declared} 与实际载荷长度 {} 不匹配",
            frame.len() - 4
        )));
    }
    let payload_str = std::str::from_utf8(&frame[4..])
        .map_err(|_| IpcError::invalid_argument("Native Messaging 帧不是有效的 UTF-8"))?;
    let value: serde_json::Value = serde_json::from_str(payload_str)
        .map_err(|_| IpcError::invalid_argument("Native Messaging 帧不是有效的 JSON"))?;
    if !value.is_object() {
        return Err(IpcError::invalid_argument("Native Messaging 载荷必须为 JSON 对象"));
    }
    Ok(value)
}

/// 从字节流读取一条 `u32 LE` + UTF-8 JSON 帧，先校验长度再分配内存以防 OOM。
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<serde_json::Value, IpcError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| IpcError::invalid_argument(format!("读取 Native Messaging 帧头失败: {e}")))?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    let mut buf = vec![0u8; 4 + declared];
    buf[..4].copy_from_slice(&header);
    reader
        .read_exact(&mut buf[4..])
        .map_err(|e| IpcError::invalid_argument(format!("读取 Native Messaging 帧体失败: {e}")))?;
    decode_native_frame(&buf)
}

/// 向字节流写入一条 `u32 LE` + UTF-8 JSON 帧。
pub fn write_native_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), IpcError> {
    let frame = encode_native_frame(msg)?;
    writer
        .write_all(&frame)
        .map_err(|e| IpcError::storage(format!("写入 Native Messaging 帧失败: {e}")))?;
    writer
        .flush()
        .map_err(|e| IpcError::storage(format!("刷新 Native Messaging 输出流失败: {e}")))
}

/// 处理已解析的 Native Messaging 请求 JSON 对象（未认证敏感指令一律 Fail-Closed）。
/// 保留无会话便捷入口供单次调用；长连接生产路径统一走 `_with_session` 版本，故显式允许 dead_code。
#[allow(dead_code)]
pub fn handle_native_request_value<P: NativeMessagingVaultProvider>(
    provider: &P,
    req: &serde_json::Value,
) -> NativeResponse {
    handle_native_request_value_with_session(provider, req, &NativeBridgeSession::new())
}

/// 带连接级认证态的 Native Messaging 请求处理器。
pub fn handle_native_request_value_with_session<P: NativeMessagingVaultProvider>(
    provider: &P,
    req: &serde_json::Value,
    session: &NativeBridgeSession,
) -> NativeResponse {
    let Some(obj) = req.as_object() else {
        return NativeResponse::err(None, IpcError::invalid_argument("请求必须为 JSON 对象"));
    };
    let req_id = obj.get("req_id").cloned();
    let Some(op) = obj.get("op").and_then(|v| v.as_str()) else {
        let mut resp = NativeResponse::err(None, IpcError::invalid_argument("缺少必填字段 op"));
        resp.req_id = req_id;
        return resp;
    };
    let sensitive = matches!(op, "query_domain" | "request_fill" | "poll_autofill" | "page_probe");
    if !provider.is_unlocked() {
        session.revoke_e2e_key();
    }
    if sensitive && !session.is_authenticated() {
        let mut r = NativeResponse::err(
            Some(op),
            IpcError {
                code: IpcErrorCode::Forbidden,
                message: "本地桥接连接未完成配对认证，已拒绝敏感指令".to_string(),
                detail: Some(NATIVE_BRIDGE_UNAUTHENTICATED_DETAIL.to_string()),
            },
        );
        r.req_id = req_id;
        return r;
    }

    let mut resp = match op {
        "auth_challenge" => match session.issue_challenge() {
            Ok((nonce, _epk)) => NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("auth_challenge".to_string()),
                status: Some("challenge_issued".to_string()),
                message: None,
                locked: Some(!provider.is_unlocked()),
                masking_mode: None,
                items: None,
                fill: None,
                autofill: None,
                req_id: None,
                nonce: Some(nonce),
                error: None,
            },
            Err(err) => NativeResponse::err(Some("auth_challenge"), err),
        },
        "auth_verify" => {
            let proof = obj
                .get("proof")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if proof.len() != 64 || !proof.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut r = NativeResponse::err(
                    Some("auth_verify"),
                    IpcError::invalid_argument("auth_verify 缺少有效的 64 位 hex proof"),
                );
                r.req_id = req_id;
                return r;
            }
            let Some(secret) = provider.bridge_pair_secret() else {
                let mut r = if !provider.is_unlocked() {
                    NativeResponse::err(
                        Some("auth_verify"),
                        IpcError::crypto_locked("金库已锁定，无法校验桥接配对挑战"),
                    )
                } else {
                    NativeResponse::err(
                        Some("auth_verify"),
                        IpcError {
                            code: IpcErrorCode::Forbidden,
                            message: "尚未生成桥接配对密钥，请先在桌面端一键注册".to_string(),
                            detail: Some("NATIVE_BRIDGE_UNPAIRED".to_string()),
                        },
                    )
                };
                r.req_id = req_id;
                return r;
            };
            let client_epk = obj
                .get("epk")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase());
            let client_id = obj
                .get("client_id")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string());
            match session.verify_proof_and_e2e(
                &proof,
                &secret,
                client_epk.as_deref(),
                client_id.as_deref(),
            ) {
                Ok(()) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("auth_verify".to_string()),
                    status: Some("authenticated".to_string()),
                    message: None,
                    locked: Some(false),
                    masking_mode: Some(provider.masking_mode()),
                    items: None,
                    fill: None,
                    autofill: None,
                    req_id: None,
                    nonce: None,
                    error: None,
                },
                Err(err) => {
                    let mut r = NativeResponse::err(Some("auth_verify"), err);
                    r.req_id = req_id;
                    return r;
                }
            }
        }
        "ping" => NativeResponse {
            ok: true,
            version: NATIVE_PROTOCOL_VERSION,
            op: Some("ping".to_string()),
            status: Some(if !provider.is_unlocked() {
                "vault_locked"
            } else if provider.masking_mode() == NativeMaskingMode::Full {
                "privacy_mask_full"
            } else {
                "ready"
            }.to_string()),
            message: None,
            locked: Some(!provider.is_unlocked()),
            masking_mode: Some(provider.masking_mode()),
            items: None,
            fill: None,
            autofill: None,
            req_id: None,
            nonce: None,
            error: None,
        },
        "status_probe" => {
            let (st, msg) = if !provider.is_unlocked() {
                ("vault_locked", "金库已锁定，无法读取当前网站凭据")
            } else if provider.masking_mode() == NativeMaskingMode::Full {
                ("privacy_mask_full", "公共防窥模式已开启，已暂停网页自动填充")
            } else {
                ("ready", "已连接 Anchor Vault 桌面端")
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("status_probe".to_string()),
                status: Some(st.to_string()),
                message: Some(msg.to_string()),
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: None,
                req_id: None,
                nonce: None,
                error: None,
            }
        }
        "wake_desktop" => {
            let reason = obj.get("reason").and_then(|v| v.as_str());
            match provider.wake_desktop(reason) {
                Ok(()) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("wake_desktop".to_string()),
                    status: Some("woken".to_string()),
                    message: Some("已唤起 Anchor Vault 桌面端".to_string()),
                    locked: Some(!provider.is_unlocked()),
                    masking_mode: Some(provider.masking_mode()),
                    items: None,
                    fill: None,
                    autofill: None,
                    req_id: None,
                    nonce: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("wake_desktop"), err),
            }
        }
        "page_probe" => {
            let Some(nonce) = obj.get("page_nonce").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                let mut r = NativeResponse::err(Some("page_probe"), IpcError::invalid_argument("page_probe 缺少 page_nonce"));
                r.req_id = req_id;
                return r;
            };
            let actual_url = obj.get("actual_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let actual_host = obj.get("actual_host").and_then(|v| v.as_str()).unwrap_or("").to_string();
            // RD-R5.5-04：按上报探针的合法 host 归约 eTLD+1 精准出队；无效 host 不出队。
            let probe_etld1 = normalize_domain(&actual_host).map(|h| extract_etld1(&h));
            let is_sandboxed_null_origin = obj
                .get("is_sandboxed_null_origin")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let is_https = obj.get("is_https").and_then(|v| v.as_bool()).unwrap_or(false);
            let is_top_frame = obj.get("is_top_frame").and_then(|v| v.as_bool()).unwrap_or(false);
            let has_hidden_trap_fields = obj.get("has_hidden_trap_fields").and_then(|v| v.as_bool()).unwrap_or(false);
            if is_sandboxed_null_origin || !is_https || !is_top_frame {
                provider.record_autofill_blocked(&actual_host, "SANDBOXED_NULL_ORIGIN_FORBIDDEN");
                let mut r = NativeResponse::err(
                    Some("page_probe"),
                    IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "检测到沙盒空来源、非 HTTPS 或非顶层页面，已拒绝记录探针".to_string(),
                        detail: Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN".to_string()),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            if has_hidden_trap_fields {
                provider.record_autofill_blocked(&actual_host, "HIDDEN_TRAP_FIELDS_FORBIDDEN");
                let mut r = NativeResponse::err(
                    Some("page_probe"),
                    IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "检测到 DOM 遮挡或隐藏陷阱表单字段，已拒绝记录探针".to_string(),
                        detail: Some("HIDDEN_TRAP_FIELDS_FORBIDDEN".to_string()),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            let probe = crate::core::agentic_autofill::BrowserPageProbe {
                page_nonce: nonce.to_string(),
                actual_url,
                actual_host,
                is_https,
                is_top_frame,
                is_sandboxed_null_origin,
                has_hidden_trap_fields,
                captured_at_ms: now_ms(),
            };
            record_page_probe_binding(probe.clone());
            crate::core::agentic_autofill::record_page_probe(probe);
            let pending_fill = if provider.is_unlocked() && provider.masking_mode() != NativeMaskingMode::Full {
                probe_etld1
                    .as_deref()
                    .and_then(crate::core::agentic_autofill::take_approved_fill_for_browser)
            } else {
                None
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("page_probe".to_string()),
                status: Some("recorded".to_string()),
                message: None,
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: pending_fill,
                req_id: None,
                nonce: None,
                error: None,
            }
        }
        "poll_autofill" => {
            // RD-R5.5-04：强制提取并规范化 domain（缺失/非法 Fail-Closed 不出队），
            // 仅等待并弹出匹配该 eTLD+1 的载荷，杜绝多标签页抢单丢包。
            let Some(domain_host) = obj
                .get("domain")
                .and_then(|v| v.as_str())
                .and_then(normalize_domain)
            else {
                let mut r = NativeResponse::err(
                    Some("poll_autofill"),
                    IpcError::invalid_argument("poll_autofill 缺少合法 domain"),
                );
                r.req_id = req_id;
                return r;
            };
            let domain_etld1 = extract_etld1(&domain_host);
            let wait_ms = obj.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0).min(25_000);
            let pending_fill = if provider.is_unlocked() && provider.masking_mode() != NativeMaskingMode::Full {
                crate::core::agentic_autofill::wait_approved_fill_for_browser(&domain_etld1, wait_ms)
            } else {
                None
            };
            NativeResponse {
                ok: true,
                version: NATIVE_PROTOCOL_VERSION,
                op: Some("poll_autofill".to_string()),
                status: Some(if pending_fill.is_some() { "fill_ready" } else { "idle" }.to_string()),
                message: None,
                locked: Some(!provider.is_unlocked()),
                masking_mode: Some(provider.masking_mode()),
                items: None,
                fill: None,
                autofill: pending_fill,
                req_id: None,
                nonce: None,
                error: None,
            }
        }
        "query_domain" => {
            if !provider.is_unlocked() {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::crypto_locked("金库已锁定，拒绝域名匹配查询"),
                );
                r.req_id = req_id;
                return r;
            }
            let Some(raw_domain) = obj.get("domain").and_then(|v| v.as_str()) else {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::invalid_argument("query_domain 缺少 domain 字段"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(domain) = normalize_domain(raw_domain) else {
                let mut r = NativeResponse::err(
                    Some("query_domain"),
                    IpcError::validation_failed("domain 格式非法或不受支持"),
                );
                r.req_id = req_id;
                return r;
            };
            match provider.query_domain(&domain) {
                Ok(items) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("query_domain".to_string()),
                    locked: Some(false),
                    masking_mode: Some(provider.masking_mode()),
                    items: Some(items),
                    fill: None,
                    status: None,
                    message: None,
                    autofill: None,
                    req_id: None,
                    nonce: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("query_domain"), err),
            }
        }
        "request_fill" => {
            if !provider.is_unlocked() {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::crypto_locked("金库已锁定，拒绝凭证填充请求"),
                );
                r.req_id = req_id;
                return r;
            }
            if provider.masking_mode() == NativeMaskingMode::Full {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError {
                        code: IpcErrorCode::ValidationFailed,
                        message: "full 掩码模式下禁止明文操作: native_fill".to_string(),
                        detail: Some(
                            "PRIVACY_MASK_BLOCKED; sensitive_action=native_fill; masking_mode=full"
                                .to_string(),
                        ),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            let Some(entity_id) = obj
                .get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少有效的 entity_id"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(raw_domain) = obj.get("domain").and_then(|v| v.as_str()) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少 domain 字段"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(domain) = normalize_domain(raw_domain) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::validation_failed("domain 格式非法或不受支持"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(origin_raw) = obj.get("origin").and_then(|v| v.as_str()) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少 origin 字段"),
                );
                r.req_id = req_id;
                return r;
            };
            let Some(origin_host) = normalize_https_origin_host(origin_raw) else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::validation_failed("request_fill 的 origin 必须为 HTTPS Origin"),
                );
                r.req_id = req_id;
                return r;
            };
            if extract_etld1(&origin_host) != extract_etld1(&domain) {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "填充请求 Origin 与目标账号域名 eTLD+1 不一致".to_string(),
                        detail: Some("NATIVE_BRIDGE_ORIGIN_MISMATCH".to_string()),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            let Some(page_nonce) = obj
                .get("page_nonce")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128)
            else {
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError::invalid_argument("request_fill 缺少 page_nonce"),
                );
                r.req_id = req_id;
                return r;
            };
            let probe = match consume_fill_probe_nonce(page_nonce, &domain) {
                Ok(probe) => probe,
                Err(err) => {
                    let mut r = NativeResponse::err(Some("request_fill"), err);
                    r.req_id = req_id;
                    return r;
                }
            };
            if probe.is_sandboxed_null_origin || !probe.is_https || !probe.is_top_frame {
                provider.record_autofill_blocked(&domain, "SANDBOXED_NULL_ORIGIN_FORBIDDEN");
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "检测到沙盒空来源、非 HTTPS 或非顶层页面，已拒绝填充".to_string(),
                        detail: Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN".to_string()),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            if probe.has_hidden_trap_fields {
                provider.record_autofill_blocked(&domain, "HIDDEN_TRAP_FIELDS_FORBIDDEN");
                let mut r = NativeResponse::err(
                    Some("request_fill"),
                    IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "检测到 DOM 遮挡或隐藏陷阱表单字段，已拒绝填充".to_string(),
                        detail: Some("HIDDEN_TRAP_FIELDS_FORBIDDEN".to_string()),
                    },
                );
                r.req_id = req_id;
                return r;
            }
            if provider.is_high_risk_fill(entity_id, &domain) {
                let mut r = match provider.request_high_risk_confirmation(entity_id, &domain, &probe) {
                    Ok(Some(request_id)) => NativeResponse {
                        ok: true,
                        version: NATIVE_PROTOCOL_VERSION,
                        op: Some("request_fill".to_string()),
                        locked: Some(false),
                        masking_mode: Some(provider.masking_mode()),
                        items: None,
                        fill: None,
                        status: Some("confirmation_required".to_string()),
                        message: Some(format!(
                            "高危域名填充已请求桌面端二次确认（请求 {request_id}），确认前不会返回任何凭据"
                        )),
                        autofill: None,
                        req_id: None,
                        nonce: None,
                        error: None,
                    },
                    Ok(None) => NativeResponse::err(
                        Some("request_fill"),
                        IpcError {
                            code: IpcErrorCode::Forbidden,
                            message: "高危域名填充需在桌面端完成二次确认，已拒绝直出凭据".to_string(),
                            detail: Some("NATIVE_BRIDGE_HIGH_RISK_CONFIRM_REQUIRED".to_string()),
                        },
                    ),
                    Err(err) => NativeResponse::err(Some("request_fill"), err),
                };
                r.req_id = req_id;
                return r;
            }
            match provider.request_fill(entity_id, &domain) {
                Ok(fill) => NativeResponse {
                    ok: true,
                    version: NATIVE_PROTOCOL_VERSION,
                    op: Some("request_fill".to_string()),
                    locked: Some(false),
                    masking_mode: Some(provider.masking_mode()),
                    items: None,
                    fill: Some(fill),
                    status: None,
                    message: None,
                    autofill: None,
                    req_id: None,
                    nonce: None,
                    error: None,
                },
                Err(err) => NativeResponse::err(Some("request_fill"), err),
            }
        }
        // 显式拒绝一切未知或写入类操作（禁止写库、禁止绕过 staging_proposals、禁止读 Cookies/DPAPI）。
        other => NativeResponse::err(
            Some(other),
            IpcError {
                code: IpcErrorCode::Forbidden,
                message: format!("Native Messaging 拒绝未授权操作: {other}"),
                detail: Some("NATIVE_OP_FORBIDDEN".to_string()),
            },
        ),
    };
    resp.req_id = req_id;
    resp
}

/// 端到端处理一条完整 `u32 LE` Native Messaging 请求帧，返回 `u32 LE` 响应帧（未认证会话）。
/// 全部调用方为同文件单测（生产路径走 `handle_native_frame_with_session`），故 `cfg(test)`。
#[cfg(test)]
pub fn handle_native_frame<P: NativeMessagingVaultProvider>(
    provider: &P,
    frame: &[u8],
) -> Vec<u8> {
    handle_native_frame_with_session(provider, frame, &NativeBridgeSession::new())
}

/// 端到端处理一条完整 `u32 LE` Native Messaging 请求帧（使用指定连接级认证会话）。
pub fn handle_native_frame_with_session<P: NativeMessagingVaultProvider>(
    provider: &P,
    frame: &[u8],
    session: &NativeBridgeSession,
) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(frame);
    let response = match read_native_frame(&mut cursor) {
        Ok(value) if cursor.position() as usize == frame.len() => {
            handle_native_request_value_with_session(provider, &value, session)
        }
        Ok(_) => NativeResponse::err(
            None,
            IpcError::invalid_argument("Native Messaging 帧存在多余尾部字节"),
        ),
        Err(err) => NativeResponse::err(None, err),
    };
    encode_wire_response(session, response)
}

fn encode_wire_response(session: &NativeBridgeSession, mut response: NativeResponse) -> Vec<u8> {
    let op = response.op.clone().unwrap_or_default();
    let mut sealed: Option<NativeEncryptedPayload> = None;
    // 服务端双边 Fail-Closed：任何携带明文凭据的 fill / autofill 响应一律强制 E2E 加密，
    // 绝不因未传 epk 或锁屏清零 E2E 密钥而降级回落明文下发。
    if response.ok {
        if let Some(fill) = response.fill.take() {
            let plaintext = match serde_json::to_vec(&fill) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(err) => {
                    return encode_native_frame(&NativeResponse::err(
                        Some("request_fill"),
                        IpcError::storage(format!("序列化填充载荷失败: {err}")),
                    ))
                    .unwrap_or_else(|_| response_frame_fallback());
                }
            };
            match session.seal_wire("request_fill", &plaintext) {
                Ok(enc) => sealed = Some(enc),
                Err(err) => {
                    return encode_native_frame(&NativeResponse::err(Some("request_fill"), err))
                        .unwrap_or_else(|_| response_frame_fallback());
                }
            }
        } else if let Some(autofill) = response.autofill.take() {
            let plaintext = match serde_json::to_vec(&autofill) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(err) => {
                    let op_name = if op.is_empty() { None } else { Some(op.as_str()) };
                    return encode_native_frame(&NativeResponse::err(
                        op_name,
                        IpcError::storage(format!("序列化代填载荷失败: {err}")),
                    ))
                    .unwrap_or_else(|_| response_frame_fallback());
                }
            };
            match session.seal_wire(&op, &plaintext) {
                Ok(enc) => sealed = Some(enc),
                Err(err) => {
                    let op_name = if op.is_empty() { None } else { Some(op.as_str()) };
                    return encode_native_frame(&NativeResponse::err(op_name, err))
                        .unwrap_or_else(|_| response_frame_fallback());
                }
            }
        }
    }
    let mut value = match serde_json::to_value(&response) {
        Ok(value) => value,
        Err(_) => return response_frame_fallback(),
    };
    if let Some(obj) = value.as_object_mut() {
        if response.ok && op == "auth_challenge" {
            if let Some(nonce_hex) = response.nonce.as_deref() {
                if let Some(epk) = session.pending_epk_for(nonce_hex) {
                    obj.insert("epk".to_string(), serde_json::Value::String(epk));
                }
            }
        }
        if let Some(enc) = sealed {
            if let Ok(enc_value) = serde_json::to_value(enc) {
                obj.insert("enc".to_string(), enc_value);
            }
        }
    }
    encode_native_frame(&value).unwrap_or_else(|_| response_frame_fallback())
}

fn response_frame_fallback() -> Vec<u8> {
    let fallback = NativeResponse::err(None, IpcError::storage("响应帧超出 64 KiB 上限"));
    encode_native_frame(&fallback).expect("fallback frame fits")
}


fn read_request_frame_raw<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, IpcError> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(IpcError::storage(format!(
                    "读取 Native Messaging 帧头失败: {err}"
                )))
            }
        }
    }
    let mut header = [0u8; 4];
    header[0] = first[0];
    reader
        .read_exact(&mut header[1..])
        .map_err(|err| IpcError::invalid_argument(format!("Native Messaging 帧头截断: {err}")))?;
    let declared = u32::from_le_bytes(header) as usize;
    if declared == 0 || declared > MAX_NATIVE_FRAME_BYTES {
        return Err(IpcError::validation_failed(format!(
            "Native Messaging 帧长度越界（允许 1..={MAX_NATIVE_FRAME_BYTES}，实际 {declared}）"
        )));
    }
    let mut buf = vec![0u8; 4 + declared];
    buf[..4].copy_from_slice(&header);
    reader
        .read_exact(&mut buf[4..])
        .map_err(|err| IpcError::invalid_argument(format!("Native Messaging 帧体截断: {err}")))?;
    Ok(Some(buf))
}

/// 持续消费浏览器 Native Messaging `stdin`/`stdout` 字节流，直至对端正常 EOF 关闭。
///
/// * 帧边界读到 0 字节（干净 EOF）立即返回 `Ok(processed_frames)`；
/// * 单帧格式错误或超限写回标准错误响应帧后安全退出，防止恶意字节流导致死循环或 OOM；
/// * 每条 stdio 会话独立维护 `NativeBridgeSession`（默认未认证 Fail-Closed）。
/// 全部调用方为同文件单测，故 `cfg(test)`（与下函数一并标注避免连带死代码）。
#[cfg(test)]
pub fn run_stdio_host_loop<R: Read, W: Write, P: NativeMessagingVaultProvider>(
    reader: &mut R,
    writer: &mut W,
    provider: &P,
) -> Result<usize, IpcError> {
    run_stdio_host_loop_with_session(reader, writer, provider, &NativeBridgeSession::new())
}

/// 与 `run_stdio_host_loop` 相同，但使用调用方提供的连接级认证会话（供集成/对抗测试注入）。
#[cfg(test)]
pub fn run_stdio_host_loop_with_session<R: Read, W: Write, P: NativeMessagingVaultProvider>(
    reader: &mut R,
    writer: &mut W,
    provider: &P,
    session: &NativeBridgeSession,
) -> Result<usize, IpcError> {
    let mut processed = 0usize;
    loop {
        let buf = match read_request_frame_raw(reader) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(err) => {
                let resp = NativeResponse::err(None, err.clone());
                let _ = write_native_frame(writer, &resp);
                return Err(err);
            }
        };
        let response_frame = handle_native_frame_with_session(provider, &buf, session);
        writer
            .write_all(&response_frame)
            .map_err(|e| IpcError::storage(format!("写入 Native Messaging 帧失败: {e}")))?;
        writer
            .flush()
            .map_err(|e| IpcError::storage(format!("刷新 Native Messaging 输出流失败: {e}")))?;
        processed = processed.saturating_add(1);
    }
    Ok(processed)
}

/// 本地桌面管道连接循环：同一长连接内逐帧并发处理（长轮询不阻塞快速指令），
/// 共享连接级 `NativeBridgeSession`（配对认证态跨帧保持）。
pub fn run_bridge_host_loop<R: Read, W: Write + Send, P: NativeMessagingVaultProvider + Sync>(
    reader: &mut R,
    writer: &mut W,
    provider: &P,
) -> Result<usize, IpcError> {
    let session = NativeBridgeSession::new();
    let writer_mu = Mutex::new(writer);
    let mut processed = 0usize;
    let scope_res: Result<(), IpcError> = std::thread::scope(|scope| -> Result<(), IpcError> {
        loop {
            let buf = match read_request_frame_raw(reader) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(err) => {
                    let resp = NativeResponse::err(None, err.clone());
                    if let Ok(mut w) = writer_mu.lock() {
                        let _ = write_native_frame(&mut **w, &resp);
                    }
                    return Err(err);
                }
            };
            processed = processed.saturating_add(1);
            let session_ref = &session;
            let writer_ref = &writer_mu;
            scope.spawn(move || {
                let response = handle_native_frame_with_session(provider, &buf, session_ref);
                if let Ok(mut w) = writer_ref.lock() {
                    let _ = w.write_all(&response);
                    let _ = w.flush();
                }
            });
        }
        Ok(())
    });
    // 连接拆除时显式吊销认证态并清零待验挑战（Zeroizing 随 guard=None 立即清零）；
    // 仅在循环退出后执行，不改变任何在途请求的逐帧判定语义。
    session.revoke();
    scope_res?;
    Ok(processed)
}

/// 绑定真实 `VaultRuntime` 的受锁态与防窥态门控提供方。
pub struct VaultRuntimeNativeProvider<'a> {
    runtime: &'a VaultRuntime,
}

impl<'a> VaultRuntimeNativeProvider<'a> {
    pub fn new(runtime: &'a VaultRuntime) -> Self {
        Self { runtime }
    }
}

impl<'a> NativeMessagingVaultProvider for VaultRuntimeNativeProvider<'a> {
    fn is_unlocked(&self) -> bool {
        !self.runtime.is_locked()
    }

    fn masking_mode(&self) -> NativeMaskingMode {
        current_masking_mode().into()
    }

    fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError> {
        if self.runtime.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝域名匹配查询"));
        }
        let query_host = normalize_domain(domain)
            .ok_or_else(|| IpcError::validation_failed("domain 格式非法"))?;

        self.runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT id, display_name, attributes_json FROM entities \
                     WHERE entity_type IN ('platform_account', 'cloud_account') \
                       AND archived_at IS NULL \
                       AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream') \
                     ORDER BY updated_at DESC, created_at DESC;",
                )
                .map_err(|e| IpcError::storage(format!("查询账号实体失败: {e}")))?;

            let rows = stmt
                .query_map(params![], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| IpcError::storage(format!("遍历账号实体失败: {e}")))?;

            let mut out = Vec::new();
            for row in rows.flatten() {
                let (entity_id, display_name, attrs_json) = row;
                let Ok(attrs) = serde_json::from_str::<EntityAttributes>(&attrs_json) else {
                    continue;
                };
                match attrs {
                    EntityAttributes::PlatformAccount(acct) => {
                        let Some(candidate_host) = acct
                            .login_url
                            .as_deref()
                            .and_then(normalize_domain)
                        else {
                            continue;
                        };
                        if !domains_match(&candidate_host, &query_host) {
                            continue;
                        }
                        out.push(NativeAccountSummary {
                            entity_id,
                            title: display_name,
                            alias_l0: Some(acct.platform_name),
                            username_display: acct.handle,
                            domain: candidate_host,
                            has_totp: acct.totp_secret_ref.is_some(),
                        });
                    }
                    EntityAttributes::CloudAccount(cloud) => {
                        let Some(candidate_host) = normalize_domain(&cloud.console_url) else {
                            continue;
                        };
                        if !domains_match(&candidate_host, &query_host) {
                            continue;
                        }
                        out.push(NativeAccountSummary {
                            entity_id,
                            title: display_name,
                            alias_l0: cloud.account_id.clone(),
                            username_display: cloud.account_id,
                            domain: candidate_host,
                            has_totp: false,
                        });
                    }
                    _ => {}
                }
            }
            Ok(out)
        })
    }

    fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError> {
        if self.runtime.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝凭证填充请求"));
        }
        if self.masking_mode() == NativeMaskingMode::Full {
            return Err(IpcError {
                code: IpcErrorCode::ValidationFailed,
                message: "full 掩码模式下禁止明文操作: native_fill".to_string(),
                detail: Some(
                    "PRIVACY_MASK_BLOCKED; sensitive_action=native_fill; masking_mode=full"
                        .to_string(),
                ),
            });
        }
        let query_host = normalize_domain(domain)
            .ok_or_else(|| IpcError::validation_failed("domain 格式非法"))?;

        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, entity_id)?;
            let (candidate_host, username, secret_ref, totp_ref) = match &detail.entity.attributes {
                EntityAttributes::PlatformAccount(acct) => {
                    let host = acct
                        .login_url
                        .as_deref()
                        .and_then(normalize_domain)
                        .ok_or_else(|| IpcError::validation_failed("目标账号缺少有效登录域名"))?;
                    let secret = acct
                        .password_ref
                        .as_ref()
                        .ok_or_else(|| IpcError::not_found("目标账号未配置可填充密码密料"))?;
                    (host, acct.handle.clone(), secret, acct.totp_secret_ref.as_ref())
                }
                EntityAttributes::CloudAccount(cloud) => {
                    let host = normalize_domain(&cloud.console_url)
                        .ok_or_else(|| IpcError::validation_failed("目标云账号缺少有效控制台域名"))?;
                    let secret = cloud
                        .root_credential_ref
                        .as_ref()
                        .ok_or_else(|| IpcError::not_found("目标云账号未配置主凭据密料"))?;
                    (host, cloud.account_id.clone(), secret, None)
                }
                _ => {
                    return Err(IpcError::validation_failed(
                        "Native Messaging 仅支持账号类实体单次填充",
                    ));
                }
            };

            if !domains_match(&candidate_host, &query_host) {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "目标账号域名与当前标签页域名不匹配，拒绝跨站填充".to_string(),
                    detail: Some("NATIVE_DOMAIN_MISMATCH".to_string()),
                });
            }

            let raw_bytes = Zeroizing::new(
                session
                    .cold
                    .get(&secret_ref.cold_blob_id)
                    .map_err(IpcError::storage)?,
            );
            let password = String::from_utf8(raw_bytes.to_vec())
                .map_err(|_| IpcError::storage("密料冷块不是有效的 UTF-8 文本"))?;

            let totp_code = if let Some(tref) = totp_ref {
                if let Ok(tbytes) = session.cold.get(&tref.cold_blob_id) {
                    let seed = Zeroizing::new(String::from_utf8_lossy(&tbytes).to_string());
                    let unix_secs = (crate::core::storage::envelope::now_millis() / 1000).max(0) as u64;
                    crate::core::totp::derive_totp_sha1_6(seed.as_str(), unix_secs)
                        .ok()
                        .map(|c| c.as_str().to_string())
                } else {
                    None
                }
            } else {
                None
            };

            repo::record_usage_event(
                &session.db,
                &RecordUsageEventRequest {
                    action: Some(UsageAction::PrivateCopy),
                    kind: Some(UsageKind::PrivateCopy),
                    target_entity_id: entity_id.to_string(),
                    target_field: Some("password".to_string()),
                    platform_id: None,
                    group_id: detail.entity.group_ids.first().cloned(),
                    context: UsageContext::Vault,
                    occurred_at: None,
                    session_id: None,
                    detail: Some(format!("native_messaging:request_fill domain={query_host}")),
                },
            )?;

            Ok(NativeFillPayload {
                entity_id: entity_id.to_string(),
                domain: candidate_host,
                username,
                password,
                totp_code,
            })
        })
    }

    fn bridge_pair_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
        crate::core::native_bridge::load_bridge_pair_secret(self.runtime)
    }

    fn is_high_risk_fill(&self, entity_id: &str, domain: &str) -> bool {
        let etld1 = extract_etld1(domain);
        let found = self.runtime.with_session(|session| {
            let row = session.db.conn().query_row(
                "SELECT service_domain, attributes_json FROM entities WHERE id = ?1;",
                [entity_id],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, String>(1)?,
                    ))
                },
            );
            Ok(match row {
                Ok((service_domain, attrs_json)) => {
                    let attrs = serde_json::from_str::<
                        crate::core::entities::EntityAttributes,
                    >(&attrs_json)
                    .ok();
                    attrs.map(|attrs| {
                        crate::core::agentic_autofill::is_high_risk_entity_or_domain(
                            &session.db,
                            service_domain.as_deref(),
                            &attrs,
                            &etld1,
                        )
                    })
                }
                Err(_) => None,
            })
        });
        match found {
            Ok(Some(high)) => high,
            // 查不到实体/锁定等回退统一域名判定，仍 Fail-Closed 走二次确认口径。
            _ => crate::core::agentic_autofill::is_high_risk_domain_unified(&etld1),
        }
    }

    fn request_high_risk_confirmation(
        &self,
        entity_id: &str,
        domain: &str,
        probe: &crate::core::agentic_autofill::BrowserPageProbe,
    ) -> Result<Option<String>, IpcError> {
        crate::core::native_bridge::prepare_bridge_high_risk_confirmation(
            self.runtime, entity_id, domain, probe,
        )
        .map(|approval| approval.map(|a| a.request_id))
    }

    fn record_autofill_blocked(&self, domain: &str, reason: &str) {
        if self.runtime.is_locked() {
            return;
        }
        let _ = self.runtime.with_session(|session| {
            let _ = crate::core::audit_chain::append_audit_event(
                session.db.conn(),
                "native_bridge_autofill_blocked",
                "native_bridge",
                None,
                &serde_json::json!({
                    "reason": reason,
                    "domain_etld1": extract_etld1(domain),
                }),
                now_ms(),
            );
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use serde_json::json;

    use super::*;

    struct MockNativeProvider {
        unlocked: AtomicBool,
        masking: NativeMaskingMode,
        fill_audits: AtomicU32,
        block_audits: AtomicU32,
        high_risk_requests: AtomicU32,
        pair_secret: Zeroizing<[u8; 32]>,
        allow_high_risk_queue: bool,
    }

    impl MockNativeProvider {
        fn new(unlocked: bool, masking: NativeMaskingMode) -> Self {
            Self {
                unlocked: AtomicBool::new(unlocked),
                masking,
                fill_audits: AtomicU32::new(0),
                block_audits: AtomicU32::new(0),
                high_risk_requests: AtomicU32::new(0),
                pair_secret: Zeroizing::new([0x11u8; 32]),
                allow_high_risk_queue: false,
            }
        }
    }

    fn authed_session<P: NativeMessagingVaultProvider>(provider: &P) -> NativeBridgeSession {
        let session = NativeBridgeSession::new();
        let ch = handle_native_request_value_with_session(
            provider,
            &json!({ "op": "auth_challenge", "version": 1 }),
            &session,
        );
        assert!(ch.ok, "challenge must succeed: {ch:?}");
        let nonce = ch.nonce.expect("challenge nonce");
        assert_eq!(nonce.len(), 64);
        let secret = provider.bridge_pair_secret().expect("pair secret");
        let proof = crate::core::crypto::hmac_sha256_hex(&secret, nonce.as_bytes());
        let vr = handle_native_request_value_with_session(
            provider,
            &json!({ "op": "auth_verify", "version": 1, "proof": proof }),
            &session,
        );
        assert!(vr.ok, "verify must succeed: {vr:?}");
        assert!(session.is_authenticated());
        session
    }

    fn mock_authed_session(provider: &MockNativeProvider) -> NativeBridgeSession {
        authed_session(provider)
    }

    fn record_test_probe(nonce: &str, host: &str, captured_at_ms: i64) {
        record_page_probe_binding(crate::core::agentic_autofill::BrowserPageProbe {
            page_nonce: nonce.to_string(),
            actual_url: format!("https://{host}/login"),
            actual_host: host.to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: false,
            has_hidden_trap_fields: false,
            captured_at_ms,
        });
    }

    fn mock_fill_request(
        provider: &MockNativeProvider,
        session: &NativeBridgeSession,
        entity_id: &str,
        domain: &str,
        origin: &str,
        page_nonce: Option<&str>,
    ) -> NativeResponse {
        let mut req = json!({
            "op": "request_fill",
            "version": 1,
            "entity_id": entity_id,
            "domain": domain,
            "origin": origin
        });
        if let Some(nonce) = page_nonce {
            req["page_nonce"] = json!(nonce);
        }
        handle_native_request_value_with_session(provider, &req, session)
    }

    impl NativeMessagingVaultProvider for MockNativeProvider {
        fn is_unlocked(&self) -> bool {
            self.unlocked.load(Ordering::SeqCst)
        }

        fn masking_mode(&self) -> NativeMaskingMode {
            self.masking
        }

        fn query_domain(&self, domain: &str) -> Result<Vec<NativeAccountSummary>, IpcError> {
            if !self.is_unlocked() {
                return Err(IpcError::crypto_locked("locked"));
            }
            if domains_match("login.example.com", domain) {
                Ok(vec![NativeAccountSummary {
                    entity_id: "ent_acct_1".to_string(),
                    title: "Example Prod".to_string(),
                    alias_l0: Some("Example Cloud".to_string()),
                    username_display: Some("ops@example.com".to_string()),
                    domain: "login.example.com".to_string(),
                    has_totp: false,
                }])
            } else {
                Ok(Vec::new())
            }
        }

        fn request_fill(&self, entity_id: &str, domain: &str) -> Result<NativeFillPayload, IpcError> {
            if !self.is_unlocked() {
                return Err(IpcError::crypto_locked("locked"));
            }
            if entity_id != "ent_acct_1" {
                return Err(IpcError::not_found("not found"));
            }
            if !domains_match("login.example.com", domain) {
                return Err(IpcError::new(IpcErrorCode::Forbidden, "domain mismatch"));
            }
            self.fill_audits.fetch_add(1, Ordering::SeqCst);
            Ok(NativeFillPayload {
                entity_id: entity_id.to_string(),
                domain: "login.example.com".to_string(),
                username: Some("ops@example.com".to_string()),
                password: "s3cr3t-oneshot-fill!".to_string(),
                totp_code: None,
            })
        }

        fn bridge_pair_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
            Some(self.pair_secret.clone())
        }

        fn request_high_risk_confirmation(
            &self,
            _entity_id: &str,
            _domain: &str,
            _probe: &crate::core::agentic_autofill::BrowserPageProbe,
        ) -> Result<Option<String>, IpcError> {
            self.high_risk_requests.fetch_add(1, Ordering::SeqCst);
            if self.allow_high_risk_queue {
                Ok(Some("af_mock_high_risk".to_string()))
            } else {
                Ok(None)
            }
        }

        fn record_autofill_blocked(&self, _domain: &str, _reason: &str) {
            self.block_audits.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn u32_le_frame_codec_and_oversized_or_malformed_rejected() {
        let payload = json!({ "op": "ping", "version": 1 });
        let frame = encode_native_frame(&payload).expect("encode valid frame");
        let expected_len = (frame.len() - 4) as u32;
        assert_eq!(&frame[..4], &expected_len.to_le_bytes());

        let decoded = decode_native_frame(&frame).expect("decode valid frame");
        assert_eq!(decoded, payload);

        let mut cursor = Cursor::new(frame.clone());
        let streamed = read_native_frame(&mut cursor).expect("stream read valid frame");
        assert_eq!(streamed, payload);

        // 超过 64 KiB（65,536 B）硬上限必须拒收
        let oversized = json!({ "op": "ping", "pad": "a".repeat(MAX_NATIVE_FRAME_BYTES) });
        let err = encode_native_frame(&oversized).expect_err("oversized encode must fail");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        let mut bad_header = Vec::from(((MAX_NATIVE_FRAME_BYTES + 1) as u32).to_le_bytes());
        bad_header.extend_from_slice(b"{}");
        let err_decode = decode_native_frame(&bad_header).expect_err("oversized decode must fail");
        assert_eq!(err_decode.code, IpcErrorCode::ValidationFailed);

        let mut bad_stream = Cursor::new(bad_header);
        let err_stream = read_native_frame(&mut bad_stream).expect_err("oversized stream must fail");
        assert_eq!(err_stream.code, IpcErrorCode::ValidationFailed);

        // 截断帧与零长度帧必须拒收
        let zero_len = vec![0, 0, 0, 0, b'{'];
        assert!(decode_native_frame(&zero_len).is_err());
        assert!(decode_native_frame(&frame[..frame.len() - 1]).is_err());
    }

    #[test]
    fn locked_vault_blocks_query_and_fill_but_allows_ping() {
        let provider = MockNativeProvider::new(false, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);

        let ping_req = encode_native_frame(&json!({ "op": "ping", "version": 1 })).unwrap();
        let ping_resp: NativeResponse =
            serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &ping_req)).unwrap())
                .unwrap();
        assert!(ping_resp.ok);
        assert_eq!(ping_resp.locked, Some(true));

        let query_req = encode_native_frame(&json!({
            "op": "query_domain",
            "version": 1,
            "domain": "sub.example.com"
        }))
        .unwrap();
        let query_resp: NativeResponse = serde_json::from_value(
            decode_native_frame(&handle_native_frame_with_session(&provider, &query_req, &session))
                .unwrap(),
        )
        .unwrap();
        assert!(!query_resp.ok);
        assert_eq!(query_resp.error.unwrap().code, IpcErrorCode::CryptoLocked);

        let fill_resp = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-locked"),
        );
        assert!(!fill_resp.ok);
        assert_eq!(fill_resp.error.unwrap().code, IpcErrorCode::CryptoLocked);
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn full_masking_mode_blocks_request_fill_with_validation_failed_and_privacy_mask_blocked() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Full);
        let session = mock_authed_session(&provider);

        let resp = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-masked"),
        );
        assert!(!resp.ok);
        let err = resp.error.as_ref().expect("error payload");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or("")
                .contains("PRIVACY_MASK_BLOCKED"),
            "expected PRIVACY_MASK_BLOCKED detail, got {:?}",
            err.detail
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unlocked_query_domain_returns_summaries_without_secrets_and_request_fill_returns_oneshot() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);

        let query_req = encode_native_frame(&json!({
            "op": "query_domain",
            "version": 1,
            "domain": "https://user:pass@app.example.com/login?next=1"
        }))
        .unwrap();
        let query_frame = handle_native_frame_with_session(&provider, &query_req, &session);
        let query_val = decode_native_frame(&query_frame).unwrap();
        let query_str = query_val.to_string();
        assert!(!query_str.contains("s3cr3t-oneshot-fill!"));
        assert!(!query_str.contains("password"));
        assert!(!query_str.contains("totp"));
        assert!(!query_str.contains("cvv"));

        let query_resp: NativeResponse = serde_json::from_value(query_val).unwrap();
        assert!(query_resp.ok);
        let items = query_resp.items.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].entity_id, "ent_acct_1");
        assert_eq!(items[0].username_display.as_deref(), Some("ops@example.com"));

        record_test_probe("nonce-ok-1", "app.example.com", now_ms());
        let fill_resp = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "app.example.com",
            "https://app.example.com",
            Some("nonce-ok-1"),
        );
        assert!(fill_resp.ok, "fill failed: {fill_resp:?}");
        let fill = fill_resp.fill.unwrap();
        assert_eq!(fill.entity_id, "ent_acct_1");
        assert_eq!(fill.password.as_str(), "s3cr3t-oneshot-fill!");
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 1);
        // Debug 输出不得泄露密码明文
        assert!(!format!("{fill:?}").contains("s3cr3t-oneshot-fill!"));
    }

    #[test]
    fn unknown_and_write_ops_are_rejected_with_forbidden() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        for op in [
            "write_vault",
            "create_entity",
            "delete_entity",
            "read_cookies",
            "dpapi_decrypt",
        ] {
            let req = encode_native_frame(&json!({ "op": op, "version": 1 })).unwrap();
            let resp: NativeResponse =
                serde_json::from_value(decode_native_frame(&handle_native_frame(&provider, &req)).unwrap())
                    .unwrap();
            assert!(!resp.ok, "op {op} must be rejected");
            assert_eq!(resp.error.unwrap().code, IpcErrorCode::Forbidden);
        }
    }

    #[test]
    fn vault_runtime_query_domain_excludes_archived_and_deleted_upstream() {
        use crate::core::entities::{
            PlatformAccountAttributes, PlatformAccountStatus, ServiceType,
        };
        use crate::core::storage::keys::VaultKeys;
        use crate::ipc::UpsertEntityRequest;

        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_native_lifecycle_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let active_id = runtime
            .with_session(|session| {
                let make_acct = |name: &str| -> String {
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
                                    login_url: Some("https://login.example.com".to_string()),
                                    login_method: None,
                                    primary_email_id: None,
                                    handle: Some(format!("{name}@example.com")),
                                    password_ref: None,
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

                let active = make_acct("ActiveAcct");
                let archived = make_acct("ArchivedAcct");
                let deleted = make_acct("DeletedUpstreamAcct");

                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'archived' WHERE id = ?1;",
                        params![archived],
                    )
                    .unwrap();
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET lifecycle_status = 'deleted_upstream' WHERE id = ?1;",
                        params![deleted],
                    )
                    .unwrap();
                Ok(active)
            })
            .unwrap();

        let provider = VaultRuntimeNativeProvider::new(&runtime);
        let secret = crate::core::native_bridge::rotate_bridge_pair_secret(&runtime)
            .unwrap()
            .expect("pair secret rotated while unlocked");
        assert_eq!(crate::core::crypto::hex_encode(&secret[..]).len(), 64);
        let hits = provider.query_domain("app.example.com").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, active_id);

        // stdio 宿主循环：空 EOF 正常返回 0
        let mut empty_in = std::io::Cursor::new(Vec::<u8>::new());
        let mut empty_out = Vec::<u8>::new();
        let zero = run_stdio_host_loop(&mut empty_in, &mut empty_out, &provider).unwrap();
        assert_eq!(zero, 0);
        assert!(empty_out.is_empty());

        // stdio 宿主循环：未认证连接对 query_domain Fail-Closed
        let mut unauth_in = Vec::new();
        unauth_in.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "query_domain", "domain": "app.example.com" }))
                .unwrap(),
        );
        let mut unauth_cursor = std::io::Cursor::new(unauth_in);
        let mut unauth_out = Vec::new();
        let unauth_count =
            run_stdio_host_loop(&mut unauth_cursor, &mut unauth_out, &provider).unwrap();
        assert_eq!(unauth_count, 1);
        let unauth_resp = read_native_frame(&mut std::io::Cursor::new(unauth_out)).unwrap();
        assert_eq!(unauth_resp["ok"], false);
        assert_eq!(unauth_resp["error"]["code"], "forbidden");
        assert_eq!(unauth_resp["error"]["detail"], "NATIVE_BRIDGE_UNAUTHENTICATED");

        // stdio 宿主循环：完成配对握手后解锁态多帧顺序往返（ping + query_domain）
        let session = authed_session(&provider);
        let mut multi_in = Vec::new();
        multi_in.extend_from_slice(&encode_native_frame(&serde_json::json!({ "op": "ping" })).unwrap());
        multi_in.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "query_domain", "domain": "app.example.com" }))
                .unwrap(),
        );
        let mut cursor_in = std::io::Cursor::new(multi_in);
        let mut out_bytes = Vec::new();
        let count = run_stdio_host_loop_with_session(&mut cursor_in, &mut out_bytes, &provider, &session)
            .unwrap();
        assert_eq!(count, 2);

        let mut resp_cursor = std::io::Cursor::new(out_bytes);
        let r1 = read_native_frame(&mut resp_cursor).unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["locked"], false);
        let r2 = read_native_frame(&mut resp_cursor).unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["items"].as_array().unwrap().len(), 1);

        // 锁态下同一已认证会话：query_domain 返回 CRYPTO_LOCKED
        runtime.lock();
        assert!(crate::core::native_bridge::load_bridge_pair_secret(&runtime).is_none());
        let mut locked_in = Vec::new();
        locked_in.extend_from_slice(
            &encode_native_frame(&serde_json::json!({ "op": "query_domain", "domain": "app.example.com" }))
                .unwrap(),
        );
        let mut locked_cursor = std::io::Cursor::new(locked_in);
        let mut locked_out = Vec::new();
        let locked_count =
            run_stdio_host_loop_with_session(&mut locked_cursor, &mut locked_out, &provider, &session)
                .unwrap();
        assert_eq!(locked_count, 1);
        let locked_resp = read_native_frame(&mut std::io::Cursor::new(locked_out)).unwrap();
        assert_eq!(locked_resp["ok"], false);
        assert_eq!(locked_resp["error"]["code"], "crypto_locked");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn etld1_shared_hosting_tenant_boundaries_and_legacy_suffixes() {
        // 共享托管后缀必须作为租户边界：alice.suffix 与 bob.suffix 不同站，子域归属租户。
        for suffix in [
            "github.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
            "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net",
        ] {
            let alice = format!("alice.{suffix}");
            let bob = format!("bob.{suffix}");
            let login = format!("login.{alice}");
            assert_eq!(extract_etld1(&alice), alice, "{suffix}");
            assert_eq!(extract_etld1(&login), alice, "{suffix}");
            assert!(domains_match(&alice, &login), "{suffix}");
            assert!(!domains_match(&alice, &bob), "{suffix}");
        }
        // S3 虚拟主机端点：租户键为完整主机；不同 bucket/region/alias/带点桶都不同站。
        for ep in [
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "s3.us-east-1.amazonaws.com.cn",
            "s3.dualstack.us-east-1.amazonaws.com",
            "s3.dualstack.us-east-1.amazonaws.com.cn",
            "s3-us-west-2.amazonaws.com",
            "s3.website.amazonaws.com",
            "s3.website-us-east-1.amazonaws.com",
            "s3.website.us-east-1.amazonaws.com",
            "s3-website.us-east-1.amazonaws.com",
            "s3-website-us-east-1.amazonaws.com",
            "s3-accelerate.amazonaws.com",
        ] {
            let alice = format!("alice.{ep}");
            let evil = format!("evil.{ep}");
            assert_eq!(extract_etld1(&alice), alice, "{ep}");
            assert_eq!(extract_etld1(&evil), evil, "{ep}");
            assert!(!domains_match(&alice, &evil), "{ep}");
            let dotted = format!("x.{alice}");
            assert_eq!(extract_etld1(&dotted), dotted, "{ep}");
            assert!(!domains_match(&alice, &dotted), "{ep}");
        }
        for (a, b) in [
            ("alice.s3.amazonaws.com", "evil.s3.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3.eu-west-1.amazonaws.com"),
            ("alice.s3.amazonaws.com", "alice.s3.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3.dualstack.us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com", "alice.s3-website-us-east-1.amazonaws.com"),
            ("alice.s3.us-east-1.amazonaws.com.cn", "alice.s3.cn-north-1.amazonaws.com.cn"),
            ("alice.s3.us-east-1.amazonaws.com.cn", "evil.s3.us-east-1.amazonaws.com.cn"),
            ("alice.s3.eu-west-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "evil.bucket.s3.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "my.bucket.s3.us-east-1.amazonaws.com"),
            ("my.bucket.s3.us-east-1.amazonaws.com", "my.bucket.s3.eu-west-1.amazonaws.com"),
            ("my.bucket.s3.amazonaws.com", "sub.my.bucket.s3.amazonaws.com"),
            ("bucket-a.s3.amazonaws.com", "sub.bucket-a.s3.amazonaws.com"),
            ("alice.s3-website.eu-west-1.amazonaws.com", "evil.s3-website.eu-west-1.amazonaws.com"),
            ("alice.s3.website.amazonaws.com", "evil.s3.website.amazonaws.com"),
            ("alice.s3.website-us-east-1.amazonaws.com", "evil.s3.website-us-east-1.amazonaws.com"),
        ] {
            assert!(!domains_match(a, b), "{a} vs {b}");
        }
        for h in [
            "my.bucket.s3.amazonaws.com",
            "my.bucket.s3.us-east-1.amazonaws.com",
            "sub.my.bucket.s3.amazonaws.com",
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "s3.amazonaws.com.cn",
            "s3.us-east-1.amazonaws.com.cn",
        ] {
            assert_eq!(extract_etld1(h), h);
        }
        assert!(domains_match("alice.s3.us-east-1.amazonaws.com", "alice.s3.us-east-1.amazonaws.com"));
        assert!(domains_match("my.bucket.s3.us-east-1.amazonaws.com", "my.bucket.s3.us-east-1.amazonaws.com"));
        assert!(!domains_match("bucket-a.s3.amazonaws.com.evil.com", "bucket-a.s3.amazonaws.com"));
        // 既有 co.uk 等双段后缀规则与普通域名不回归。
        assert_eq!(extract_etld1("portal.service.co.uk"), "service.co.uk");
        assert_eq!(extract_etld1("service.co.uk"), "service.co.uk");
        assert!(domains_match("portal.service.co.uk", "service.co.uk"));
        assert!(!domains_match("portal.other.co.uk", "portal.service.co.uk"));
        assert_eq!(extract_etld1("login.example.com"), "example.com");
        assert!(domains_match("login.example.com", "example.com"));
        assert!(!domains_match("example.com.evil.com", "example.com"));
    }

    #[test]
    fn adv17_unpaired_sensitive_ops_forbidden_and_zero_secret_leak() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = NativeBridgeSession::new();
        let ops = [
            json!({ "op": "query_domain", "version": 1, "domain": "login.example.com" }),
            json!({ "op": "request_fill", "version": 1, "entity_id": "ent_acct_1", "domain": "login.example.com" }),
            json!({ "op": "poll_autofill", "version": 1, "domain": "login.example.com" }),
            json!({ "op": "page_probe", "version": 1, "page_nonce": "probe-unauth", "actual_url": "https://login.example.com", "actual_host": "login.example.com", "is_https": true, "is_top_frame": true }),
        ];
        for req in ops {
            let resp = handle_native_request_value_with_session(&provider, &req, &session);
            assert!(!resp.ok, "op {} must be forbidden unauthenticated", req["op"]);
            let err = resp.error.as_ref().expect("error payload");
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("NATIVE_BRIDGE_UNAUTHENTICATED"));
            let dumped = serde_json::to_string(&resp).unwrap();
            assert!(!dumped.contains("s3cr3t-oneshot-fill!"));
            assert!(!dumped.contains("ops@example.com"));
        }
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);

        // 非敏指令未认证仍放行（仅认证握手与健康探测）
        for op in ["ping", "status_probe", "wake_desktop"] {
            let resp = handle_native_request_value_with_session(
                &provider,
                &json!({ "op": op, "version": 1 }),
                &session,
            );
            assert!(resp.ok, "non-sensitive op {op} must stay allowed");
        }
        let ch = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "auth_challenge", "version": 1 }),
            &session,
        );
        assert!(ch.ok);
        assert_eq!(ch.nonce.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn adv17_auth_hmac_valid_wrong_and_nonce_replay_rejected() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = NativeBridgeSession::new();
        let challenge = |s: &NativeBridgeSession| {
            let r = handle_native_request_value_with_session(
                &provider,
                &json!({ "op": "auth_challenge", "version": 1 }),
                s,
            );
            assert!(r.ok);
            r.nonce.expect("nonce")
        };
        // 错误 HMAC：必须拒绝且会话仍未认证
        let nonce = challenge(&session);
        let wrong = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "auth_verify", "version": 1, "proof": "0".repeat(64) }),
            &session,
        );
        assert!(!wrong.ok);
        let err = wrong.error.unwrap();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("NATIVE_BRIDGE_AUTH_FAILED"));
        assert!(!session.is_authenticated());
        // 失败后原挑战已立即销毁，即使补发正确 HMAC 也不得复用
        let late_proof = crate::core::crypto::hmac_sha256_hex(&provider.pair_secret, nonce.as_bytes());
        let late = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "auth_verify", "version": 1, "proof": late_proof }),
            &session,
        );
        assert!(!late.ok);

        // 合法挑战-响应（HMAC-SHA256）通过后可访问敏感指令
        let nonce2 = challenge(&session);
        let proof2 = crate::core::crypto::hmac_sha256_hex(&provider.pair_secret, nonce2.as_bytes());
        let ok = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "auth_verify", "version": 1, "proof": proof2 }),
            &session,
        );
        assert!(ok.ok);
        assert_eq!(ok.status.as_deref(), Some("authenticated"));
        assert!(session.is_authenticated());

        // 重放同一个 auth_verify 请求必须拒绝（挑战已一次性销毁）
        let replay = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "auth_verify", "version": 1, "proof": proof2 }),
            &session,
        );
        assert!(!replay.ok);
        assert_eq!(replay.error.unwrap().code, IpcErrorCode::Forbidden);

        let query = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "query_domain", "version": 1, "domain": "login.example.com" }),
            &session,
        );
        assert!(query.ok);
        assert_eq!(query.items.unwrap().len(), 1);
    }

    #[test]
    fn adv17_request_fill_requires_fresh_origin_bound_page_nonce() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);

        // 缺 page_nonce 必拒
        let missing = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            None,
        );
        assert!(!missing.ok);
        assert_eq!(missing.error.unwrap().code, IpcErrorCode::InvalidArgument);
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);

        // origin 与目标域名 eTLD+1 不一致必拒
        record_test_probe("nonce-origin-mismatch", "login.example.com", now_ms());
        let mismatch = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://evil.example.net",
            Some("nonce-origin-mismatch"),
        );
        assert!(!mismatch.ok);
        assert_eq!(mismatch.error.unwrap().code, IpcErrorCode::Forbidden);

        // 过期（>60s）或未登记的 page_nonce 必拒
        record_test_probe("nonce-expired", "login.example.com", now_ms() - 61_000);
        let expired = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-expired"),
        );
        assert!(!expired.ok);
        assert_eq!(expired.error.unwrap().detail.as_deref(), Some("NATIVE_BRIDGE_PAGE_NONCE_INVALID"));

        let unknown = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-never-recorded"),
        );
        assert!(!unknown.ok);
        assert_eq!(unknown.error.unwrap().code, IpcErrorCode::Forbidden);

        // 合法一次性 page_nonce + 匹配 Origin：放行一次
        record_test_probe("nonce-valid-once", "login.example.com", now_ms());
        let ok = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-valid-once"),
        );
        assert!(ok.ok, "valid nonce fill failed: {ok:?}");
        assert_eq!(
            ok.fill.as_ref().unwrap().password.as_str(),
            "s3cr3t-oneshot-fill!"
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 1);

        // 重放同一 page_nonce 必拒
        let replay = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-valid-once"),
        );
        assert!(!replay.ok);
        assert_eq!(
            replay.error.unwrap().detail.as_deref(),
            Some("NATIVE_BRIDGE_PAGE_NONCE_INVALID")
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn adv17_high_risk_domain_requires_desktop_confirmation_never_leaks() {
        // 未排队桌面确认时：高危域必须拒绝直出凭据
        let blocked = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&blocked);
        record_test_probe("nonce-bank-1", "app.mybank.com", now_ms());
        let r = mock_fill_request(
            &blocked,
            &session,
            "ent_acct_1",
            "app.mybank.com",
            "https://app.mybank.com",
            Some("nonce-bank-1"),
        );
        assert!(!r.ok);
        let err = r.error.as_ref().unwrap();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(
            err.detail.as_deref(),
            Some("NATIVE_BRIDGE_HIGH_RISK_CONFIRM_REQUIRED")
        );
        assert_eq!(blocked.fill_audits.load(Ordering::SeqCst), 0);
        assert_eq!(blocked.high_risk_requests.load(Ordering::SeqCst), 1);
        assert!(!serde_json::to_string(&r).unwrap().contains("s3cr3t-oneshot-fill!"));

        // 已排队桌面确认：响应仅要求二次确认，绝不携带密料
        let mut queued = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        queued.allow_high_risk_queue = true;
        let session2 = mock_authed_session(&queued);
        record_test_probe("nonce-bank-2", "app.mybank.com", now_ms());
        let r2 = mock_fill_request(
            &queued,
            &session2,
            "ent_acct_1",
            "app.mybank.com",
            "https://app.mybank.com",
            Some("nonce-bank-2"),
        );
        assert!(r2.ok);
        assert_eq!(r2.status.as_deref(), Some("confirmation_required"));
        assert!(r2.fill.is_none());
        assert_eq!(queued.fill_audits.load(Ordering::SeqCst), 0);
        let dumped = serde_json::to_string(&r2).unwrap();
        assert!(!dumped.contains("s3cr3t-oneshot-fill!"));
        assert!(!dumped.contains("ops@example.com"));
    }

    struct PollTempDir(std::path::PathBuf);
    impl PollTempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "av_nm_{tag}_{}_{}",
                std::process::id(),
                now_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for PollTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn seed_poll_account(rt: &VaultRuntime) {
        rt.with_session(|s| {
            let pw_blob = s
                .cold
                .put(b"PollPass#4242", Some("text/plain"))
                .unwrap();
            let attrs: crate::core::entities::EntityAttributes =
                serde_json::from_value(json!({
                    "kind": "platform_account",
                    "platform_name": "GammaPoll",
                    "service_type": "social_custom",
                    "login_url": "https://login.gamma-poll.com/signin",
                    "handle": "gamma-poll-user",
                    "password_ref": {
                        "kind": "password",
                        "cold_blob_id": pw_blob.blob_id,
                        "hint": null
                    }
                }))
                .unwrap();
            crate::core::storage::sqlcipher::repo::upsert_entity(
                &s.db,
                &s.cold,
                &crate::ipc::UpsertEntityRequest {
                    id: None,
                    display_name: "GammaPoll".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: attrs,
                    change_source: Some(crate::core::entities::ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn rd5504_poll_autofill_domain_gate_and_per_domain_delivery() {
        use crate::core::storage::keys::VaultKeys;
        let dir = PollTempDir::new("poll");
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();
        seed_poll_account(&rt);

        let probe = crate::core::agentic_autofill::BrowserPageProbe {
            page_nonce: "rd5504-poll-nonce".to_string(),
            actual_url: "https://login.gamma-poll.com/signin".to_string(),
            actual_host: "login.gamma-poll.com".to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: false,
            has_hidden_trap_fields: false,
            captured_at_ms: now_ms(),
        };
        // 全局 masking 仅在 prepare 紧前置 Balanced 以收窄与其他并行测试的竞态窗口。
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let approval = crate::core::agentic_autofill::prepare_agentic_autofill(
            &rt,
            "ag-poll",
            "Agent",
            &crate::core::mcp_server::McpSessionBoundary::default(),
            "login.gamma-poll.com",
            crate::core::agentic_autofill::AutofillIntent::Credentials,
            None,
            Some(probe),
        )
        .unwrap();
        crate::core::agentic_autofill::execute_approved_autofill(&rt, &approval.request_id)
            .unwrap();

        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);

        // 缺 domain：Fail-Closed InvalidArgument，且不取走已批准载荷。
        let miss = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "poll_autofill", "version": 1, "wait_ms": 10 }),
            &session,
        );
        assert!(!miss.ok);
        assert_eq!(
            miss.error.as_ref().unwrap().code,
            IpcErrorCode::InvalidArgument
        );
        assert!(miss.autofill.is_none());

        // 错域轮询：idle 且不误取 gamma-poll 载荷（载荷留队待对域领取）。
        let wrong = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "poll_autofill", "version": 1, "domain": "delta-poll.org", "wait_ms": 30 }),
            &session,
        );
        assert!(wrong.ok);
        assert_eq!(wrong.status.as_deref(), Some("idle"));
        assert!(wrong.autofill.is_none());

        // 对域轮询：精准投递本域载荷。
        let right = handle_native_request_value_with_session(
            &provider,
            &json!({ "op": "poll_autofill", "version": 1, "domain": "login.gamma-poll.com", "wait_ms": 500 }),
            &session,
        );
        assert!(right.ok);
        assert_eq!(right.status.as_deref(), Some("fill_ready"));
        let delivered = right.autofill.expect("对域载荷应被投递");
        assert_eq!(delivered.domain, "login.gamma-poll.com");
        assert_eq!(delivered.username.as_deref(), Some("gamma-poll-user"));
    }

    #[test]
    fn rd5504_request_fill_high_risk_unified_domain_policy_never_leaks() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);

        // chase.com：统一域名兜底高危 → 必须二次确认且零密料直出。
        record_test_probe("nonce-chase-1", "www.chase.com", now_ms());
        let r = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "www.chase.com",
            "https://www.chase.com",
            Some("nonce-chase-1"),
        );
        assert!(!r.ok);
        assert_eq!(
            r.error.as_ref().unwrap().detail.as_deref(),
            Some("NATIVE_BRIDGE_HIGH_RISK_CONFIRM_REQUIRED")
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
        assert_eq!(provider.high_risk_requests.load(Ordering::SeqCst), 1);

        // openai.com：基线平台政策（recommended_totp）高危 → 同样二次确认。
        record_test_probe("nonce-oai-1", "platform.openai.com", now_ms());
        let r2 = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "platform.openai.com",
            "https://platform.openai.com",
            Some("nonce-oai-1"),
        );
        assert!(!r2.ok);
        assert_eq!(
            r2.error.as_ref().unwrap().detail.as_deref(),
            Some("NATIVE_BRIDGE_HIGH_RISK_CONFIRM_REQUIRED")
        );
        assert_eq!(provider.high_risk_requests.load(Ordering::SeqCst), 2);
        assert!(!serde_json::to_string(&r2).unwrap().contains("s3cr3t-oneshot-fill!"));

        // 普通域 notes.example.org：不走高危确认（Mock 按域不匹配返回普通 Forbidden）。
        record_test_probe("nonce-notes-1", "notes.example.org", now_ms());
        let r3 = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "notes.example.org",
            "https://notes.example.org",
            Some("nonce-notes-1"),
        );
        assert!(!r3.ok);
        assert_ne!(
            r3.error.as_ref().unwrap().detail.as_deref(),
            Some("NATIVE_BRIDGE_HIGH_RISK_CONFIRM_REQUIRED")
        );
        assert_eq!(provider.high_risk_requests.load(Ordering::SeqCst), 2);
    }

    fn adv20_e2e_handshake(
        provider: &MockNativeProvider,
        session: &NativeBridgeSession,
        client_id: &str,
    ) -> [u8; 32] {
        let challenge_frame =
            encode_native_frame(&json!({ "op": "auth_challenge", "version": 1 })).unwrap();
        let challenge =
            decode_native_frame(&handle_native_frame_with_session(provider, &challenge_frame, session))
                .unwrap();
        assert_eq!(challenge["ok"], true);
        let nonce = challenge["nonce"].as_str().expect("nonce").to_string();
        let server_epk = challenge["epk"].as_str().expect("epk").to_string();
        assert_eq!(nonce.len(), 64);
        assert_eq!(server_epk.len(), 130);
        let client_secret = [0x33u8; 32];
        let client_key = p256::SecretKey::from_slice(&client_secret).unwrap();
        let client_pub = crate::core::crypto::hex_encode(
            client_key.public_key().to_encoded_point(false).as_bytes(),
        );
        let secret = provider.bridge_pair_secret().unwrap();
        let proof = crate::core::crypto::hmac_sha256_hex(&secret, nonce.as_bytes());
        let verify_frame = encode_native_frame(&json!({
            "op": "auth_verify", "version": 1, "proof": proof,
            "epk": client_pub, "client_id": client_id
        }))
        .unwrap();
        let verify =
            decode_native_frame(&handle_native_frame_with_session(provider, &verify_frame, session))
                .unwrap();
        assert_eq!(verify["ok"], true, "verify failed: {verify}");
        assert!(session.is_authenticated());
        assert!(session.has_e2e_key());
        let peer = p256::PublicKey::from_sec1_bytes(&hex_to_bytes(&server_epk).unwrap()).unwrap();
        let scalar = client_key.to_nonzero_scalar();
        let shared_point =
            (p256::ProjectivePoint::from(*peer.as_affine()) * scalar.as_ref()).to_affine();
        let shared = shared_point.to_encoded_point(false);
        let mut key = [0u8; 32];
        let hkdf = Hkdf::<Sha256>::new(Some(nonce.as_bytes()), &shared.as_bytes()[1..33]);
        let info = format!("av-bridge-e2e-v1|{}|{}", client_pub, server_epk);
        hkdf.expand(info.as_bytes(), &mut key).unwrap();
        key
    }

    #[test]
    fn adv20_webcrypto_vectors_match_rust_ecdh_hkdf_aes256gcm() {
        let server_secret = [0x22u8; 32];
        let client_pub = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
        let server_pub = "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285";
        let expected_key = "728e38dd4e1a39bf0527dc422c19d85e1fea0e6155a70de710674d822f633917";
        let expected_ct = "c6b4adfa52d492cce2a163ff631fd237bbc39b45b27f495ba8e7b5e40045f94a9a2d7778114089824244435b2d282b4a8c1bc62bf8c8672af780ad4f11c91b0353b417556d152d54300debff86d1497cefe178c8f17879d12beec53bdd1654e812795f8c2af47a3fc8c9cbc022765a07a08f72c8b3bd49d7916efaa6c376392d98785c257f75b5d562";
        let server_key = p256::SecretKey::from_slice(&server_secret).unwrap();
        assert_eq!(
            crate::core::crypto::hex_encode(
                server_key.public_key().to_encoded_point(false).as_bytes()
            ),
            server_pub
        );
        let nonce_hex = "aa".repeat(32);
        let key =
            derive_e2e_session_key(&server_secret, server_pub, &nonce_hex, client_pub).unwrap();
        assert_eq!(crate::core::crypto::hex_encode(&key), expected_key);
        let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let aad = b"ext|request_fill|1";
        let plaintext = br#"{"entity_id":"ent_1","domain":"login.example.com","username":"u@example.com","password":"P@ssw0rd!","totp_code":"654321"}"#;
        let (ciphertext, tag) = aes_gcm_seal(&key, &nonce, aad, plaintext);
        let mut combined = ciphertext;
        combined.extend_from_slice(&tag);
        assert_eq!(crate::core::crypto::hex_encode(&combined), expected_ct);
        let opened =
            aes_gcm_open(&key, &nonce, aad, &hex_to_bytes(expected_ct).unwrap()).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn adv20_e2e_fill_encryption_rejects_replay_tamper_and_revoke() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = NativeBridgeSession::new();
        let _client_key = adv20_e2e_handshake(&provider, &session, "ext-p001");
        record_test_probe("nonce-adv20-e2e-1", "login.example.com", now_ms());
        let req = encode_native_frame(&json!({
            "op": "request_fill", "version": 1, "entity_id": "ent_acct_1",
            "domain": "login.example.com", "origin": "https://login.example.com",
            "page_nonce": "nonce-adv20-e2e-1"
        }))
        .unwrap();
        let frame = handle_native_frame_with_session(&provider, &req, &session);
        assert!(!String::from_utf8_lossy(&frame).contains("s3cr3t-oneshot-fill!"));
        let resp = decode_native_frame(&frame).unwrap();
        assert_eq!(resp["ok"], true);
        assert!(resp.get("fill").is_none());
        let enc: NativeEncryptedPayload =
            serde_json::from_value(resp.get("enc").expect("enc").clone()).unwrap();
        assert_eq!(enc.s, 1);
        let plaintext = session.open_encrypted_frame("request_fill", &enc).unwrap();
        let fill: NativeFillPayload = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(fill.password, "s3cr3t-oneshot-fill!");
        assert_eq!(fill.username.as_deref(), Some("ops@example.com"));
        let replay = session.open_encrypted_frame("request_fill", &enc).unwrap_err();
        assert_eq!(replay.code, IpcErrorCode::Forbidden);
        assert_eq!(
            replay.detail.as_deref(),
            Some("NATIVE_BRIDGE_REPLAY_OR_TAMPER")
        );
        assert!(!session.has_e2e_key());
        assert!(!session.is_authenticated());

        let provider2 = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session2 = NativeBridgeSession::new();
        let _ = adv20_e2e_handshake(&provider2, &session2, "ext-p001");
        record_test_probe("nonce-adv20-e2e-2", "login.example.com", now_ms());
        let req2 = encode_native_frame(&json!({
            "op": "request_fill", "version": 1, "entity_id": "ent_acct_1",
            "domain": "login.example.com", "origin": "https://login.example.com",
            "page_nonce": "nonce-adv20-e2e-2"
        }))
        .unwrap();
        let frame2 = handle_native_frame_with_session(&provider2, &req2, &session2);
        let resp2 = decode_native_frame(&frame2).unwrap();
        let mut enc2: NativeEncryptedPayload =
            serde_json::from_value(resp2.get("enc").expect("enc").clone()).unwrap();
        let mut raw = hex_to_bytes(&enc2.c).unwrap();
        raw[0] ^= 1;
        enc2.c = crate::core::crypto::hex_encode(&raw);
        let tamper = session2.open_encrypted_frame("request_fill", &enc2).unwrap_err();
        assert_eq!(tamper.code, IpcErrorCode::Forbidden);
        assert_eq!(
            tamper.detail.as_deref(),
            Some("NATIVE_BRIDGE_REPLAY_OR_TAMPER")
        );
        assert!(!session2.has_e2e_key());

        let provider3 = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session3 = NativeBridgeSession::new();
        let _ = adv20_e2e_handshake(&provider3, &session3, "ext-p001");
        assert!(session3.has_e2e_key());
        session3.revoke();
        assert!(!session3.has_e2e_key());
        assert!(!session3.is_authenticated());
    }

    #[test]
    fn adv20_wire_refuses_plaintext_fill_without_e2e_key_and_after_lock_revoke() {
        // 1) 未协商 epk 的已认证会话请求 fill 时，服务端必须 Fail-Closed 拒发明文
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let legacy_session = mock_authed_session(&provider);
        assert!(legacy_session.is_authenticated());
        assert!(!legacy_session.has_e2e_key());
        record_test_probe("nonce-adv20-no-e2e-1", "login.example.com", now_ms());
        let req1 = encode_native_frame(&json!({
            "op": "request_fill", "version": 1, "entity_id": "ent_acct_1",
            "domain": "login.example.com", "origin": "https://login.example.com",
            "page_nonce": "nonce-adv20-no-e2e-1"
        }))
        .unwrap();
        let frame1 = handle_native_frame_with_session(&provider, &req1, &legacy_session);
        assert!(!String::from_utf8_lossy(&frame1).contains("s3cr3t-oneshot-fill!"));
        let resp1 = decode_native_frame(&frame1).unwrap();
        assert_eq!(resp1["ok"], false);
        assert_eq!(resp1["error"]["code"], "forbidden");
        assert_eq!(resp1["error"]["detail"], "NATIVE_BRIDGE_E2E_NO_KEY");
        assert!(resp1.get("fill").is_none());
        assert!(resp1.get("enc").is_none());

        // 2) E2E 握手后触发锁屏清零会话密钥，即便复用旧管道并重新解锁，也绝不可降级明文下发
        let session = NativeBridgeSession::new();
        let _ = adv20_e2e_handshake(&provider, &session, "ext-p001-lock");
        assert!(session.has_e2e_key());
        on_vault_locked_sessions();
        assert!(!session.has_e2e_key());
        assert!(session.is_authenticated());
        record_test_probe("nonce-adv20-no-e2e-2", "login.example.com", now_ms());
        let req2 = encode_native_frame(&json!({
            "op": "request_fill", "version": 1, "entity_id": "ent_acct_1",
            "domain": "login.example.com", "origin": "https://login.example.com",
            "page_nonce": "nonce-adv20-no-e2e-2"
        }))
        .unwrap();
        let frame2 = handle_native_frame_with_session(&provider, &req2, &session);
        assert!(!String::from_utf8_lossy(&frame2).contains("s3cr3t-oneshot-fill!"));
        let resp2 = decode_native_frame(&frame2).unwrap();
        assert_eq!(resp2["ok"], false);
        assert_eq!(resp2["error"]["code"], "forbidden");
        assert_eq!(resp2["error"]["detail"], "NATIVE_BRIDGE_E2E_NO_KEY");
        assert!(resp2.get("fill").is_none());
        assert!(resp2.get("enc").is_none());
    }

    #[test]
    fn adv20_sandboxed_probe_and_hidden_trap_rejected_with_audit() {
        let provider = MockNativeProvider::new(true, NativeMaskingMode::Balanced);
        let session = mock_authed_session(&provider);
        let base = |op: &str| {
            json!({
                "op": op, "version": 1, "page_nonce": "probe-adv20",
                "actual_url": "https://login.example.com", "actual_host": "login.example.com",
                "is_https": true, "is_top_frame": true,
                "is_sandboxed_null_origin": false, "has_hidden_trap_fields": false
            })
        };
        let missing = handle_native_request_value_with_session(
            &provider,
            &json!({
                "op": "page_probe", "version": 1, "page_nonce": "probe-adv20-missing",
                "actual_url": "https://login.example.com", "actual_host": "login.example.com",
                "is_https": true, "is_top_frame": true
            }),
            &session,
        );
        assert!(!missing.ok);
        assert_eq!(
            missing.error.as_ref().unwrap().detail.as_deref(),
            Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN")
        );
        assert_eq!(provider.block_audits.load(Ordering::SeqCst), 1);

        for (field, value, detail) in [
            ("is_sandboxed_null_origin", json!(true), "SANDBOXED_NULL_ORIGIN_FORBIDDEN"),
            ("is_https", json!(false), "SANDBOXED_NULL_ORIGIN_FORBIDDEN"),
            ("is_top_frame", json!(false), "SANDBOXED_NULL_ORIGIN_FORBIDDEN"),
            ("has_hidden_trap_fields", json!(true), "HIDDEN_TRAP_FIELDS_FORBIDDEN"),
        ] {
            let mut req = base("page_probe");
            req[field] = value;
            let resp = handle_native_request_value_with_session(&provider, &req, &session);
            assert!(!resp.ok, "{field} must reject");
            let err = resp.error.unwrap();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some(detail));
        }
        assert_eq!(provider.block_audits.load(Ordering::SeqCst), 5);

        record_page_probe_binding(crate::core::agentic_autofill::BrowserPageProbe {
            page_nonce: "nonce-adv20-fill-sandbox".to_string(),
            actual_url: "https://login.example.com".to_string(),
            actual_host: "login.example.com".to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: true,
            has_hidden_trap_fields: false,
            captured_at_ms: now_ms(),
        });
        let sandbox_fill = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-adv20-fill-sandbox"),
        );
        assert!(!sandbox_fill.ok);
        assert_eq!(
            sandbox_fill.error.as_ref().unwrap().detail.as_deref(),
            Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN")
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
        assert_eq!(provider.block_audits.load(Ordering::SeqCst), 6);

        record_page_probe_binding(crate::core::agentic_autofill::BrowserPageProbe {
            page_nonce: "nonce-adv20-fill-trap".to_string(),
            actual_url: "https://login.example.com".to_string(),
            actual_host: "login.example.com".to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: false,
            has_hidden_trap_fields: true,
            captured_at_ms: now_ms(),
        });
        let trap_fill = mock_fill_request(
            &provider,
            &session,
            "ent_acct_1",
            "login.example.com",
            "https://login.example.com",
            Some("nonce-adv20-fill-trap"),
        );
        assert!(!trap_fill.ok);
        assert_eq!(
            trap_fill.error.as_ref().unwrap().detail.as_deref(),
            Some("HIDDEN_TRAP_FIELDS_FORBIDDEN")
        );
        assert_eq!(provider.fill_audits.load(Ordering::SeqCst), 0);
        assert_eq!(provider.block_audits.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn adv20_vault_runtime_provider_records_nonsensitive_block_audit() {
        use crate::core::storage::keys::VaultKeys;
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_adv20_audit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let provider = VaultRuntimeNativeProvider::new(&runtime);
        provider.record_autofill_blocked("login.example.com", "HIDDEN_TRAP_FIELDS_FORBIDDEN");
        let events = runtime
            .with_session(|session| {
                crate::core::audit_chain::list_audit_chain_events(session.db.conn(), 20)
            })
            .unwrap();
        assert!(events.iter().any(|e| {
            e.action_kind == "native_bridge_autofill_blocked"
                && e.summary_json.contains("HIDDEN_TRAP_FIELDS_FORBIDDEN")
                && e.summary_json.contains("example.com")
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
