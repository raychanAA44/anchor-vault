//! 家庭共享 `ShareGroupKey`：独立 256-bit 组密钥 + HKDF 域 5 (`av.v1.share_group`) + 成员角色信封与轮换。
//!
//! 安全不变量：
//! * 分组封装密钥仅由独立 256-bit `ShareGroupKey` 经 HKDF-SHA256 域 5 派生，绝不共享主 DEK；
//! * 成员信封显式支持 `owner` / `editor` / `viewer` 三种角色，密钥本体以 XChaCha20-Poly1305 封装，
//!   AAD 绑定完整信封头（组 ID / 成员 / 角色 / 轮次 / 算法 / 公钥 / PQC 预留槽）；
//! * 非对称封装头默认标注 `kem_alg: "x25519-ed25519-v1"`，并预留 Hybrid PQC `"x25519-mlkem768"`
//!   与 `pqc_kem_ciphertext_b64: Option<String>` 无损序列化槽位；
//! * 成员移除必须生成 `key_epoch + 1` 的新 `ShareGroupKey` 并重封所有剩余成员信封，
//!   旧密钥因 HKDF 输入与轮次/AAD 变化无法解开新轮换载荷（前向保密）。

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::core::crypto::{self, KEY_LEN};
use crate::ipc::{IpcError, IpcErrorCode};

/// HKDF 域 5：家庭共享组专用派生域（与 DB / 热图 / 冷块 / 邮件 / 口令 HMAC 域严格隔离）。
pub const HKDF_DOMAIN_SHARE_GROUP: &[u8] = b"av.v1.share_group";
pub const KEM_ALG_X25519_ED25519_V1: &str = "x25519-ed25519-v1";
/// Hybrid PQC 主槽位：对齐 IETF `draft-connolly-cfrg-xwing-kem`（ML-KEM-768 + X25519）。
pub const KEM_ALG_XWING_MLKEM768_X25519: &str = "xwing-mlkem768-x25519";
/// 旧版 Hybrid PQC 兼容别名（保留向前兼容解析）。
pub const KEM_ALG_X25519_MLKEM768: &str = "x25519-mlkem768";
/// IETF X-Wing 规范固定字节长度（ML-KEM-768 ek=1184B + X25519 pk=32B = 1216B；ct=1088B+32B=1120B；seed=32B）。
pub const XWING_PK_LEN: usize = 1216;
pub const XWING_CT_LEN: usize = 1120;
pub const XWING_SEED_LEN: usize = 32;
pub const SHARE_GROUP_KEY_STORAGE_VERSION: u8 = 1;
pub const SHARE_GROUP_KEY_STORAGE_LEN: usize = 1 + 8 + KEY_LEN;

/// 校验 IETF X-Wing 公钥/密文/种子长度边界（Fail-Closed）。
pub fn validate_xwing_material(
    pk: Option<&[u8]>,
    ct: Option<&[u8]>,
    seed: Option<&[u8]>,
) -> Result<(), IpcError> {
    if let Some(bytes) = pk {
        if bytes.len() != XWING_PK_LEN {
            return Err(validation_error(
                format!("X-Wing 公钥长度必须为 {XWING_PK_LEN} 字节，实际 {}", bytes.len()),
                "SHARE_GROUP_XWING_PK_LEN_INVALID",
            ));
        }
    }
    if let Some(bytes) = ct {
        if bytes.len() != XWING_CT_LEN {
            return Err(validation_error(
                format!("X-Wing 密文长度必须为 {XWING_CT_LEN} 字节，实际 {}", bytes.len()),
                "SHARE_GROUP_XWING_CT_LEN_INVALID",
            ));
        }
    }
    if let Some(bytes) = seed {
        if bytes.len() != XWING_SEED_LEN {
            return Err(validation_error(
                format!("X-Wing 种子长度必须为 {XWING_SEED_LEN} 字节，实际 {}", bytes.len()),
                "SHARE_GROUP_XWING_SEED_LEN_INVALID",
            ));
        }
    }
    Ok(())
}

/// 判定是否为受支持的 Hybrid PQC KEM 算法（主槽位 `xwing-mlkem768-x25519` 或兼容别名 `x25519-mlkem768`）。
#[inline]
pub fn is_supported_pqc_kem_alg(kem_alg: &str) -> bool {
    kem_alg == KEM_ALG_XWING_MLKEM768_X25519 || kem_alg == KEM_ALG_X25519_MLKEM768
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareGroupRole {
    Owner,
    Editor,
    Viewer,
}

impl ShareGroupRole {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareGroupRole::Owner => "owner",
            ShareGroupRole::Editor => "editor",
            ShareGroupRole::Viewer => "viewer",
        }
    }
}

/// 256-bit 独立家庭共享组密钥（绝不与主 DEK 共享；离开作用域自动清零）。
pub struct ShareGroupKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    epoch: u64,
}

impl std::fmt::Debug for ShareGroupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShareGroupKey(<redacted>, epoch={})", self.epoch)
    }
}

impl ShareGroupKey {
    pub fn generate(epoch: u64) -> Result<Self, IpcError> {
        let bytes = crypto::random_bytes::<KEY_LEN>()
            .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
        Ok(Self {
            key: Zeroizing::new(bytes),
            epoch,
        })
    }

    pub fn from_raw(key: [u8; KEY_LEN], epoch: u64) -> Self {
        Self {
            key: Zeroizing::new(key),
            epoch,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// HKDF-SHA256 域 5 派生分组封装密钥。
    pub fn derive_wrap_key(&self, hkdf_salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IpcError> {
        validate_salt(hkdf_salt)?;
        let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), &self.key[..]);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(HKDF_DOMAIN_SHARE_GROUP, &mut out[..])
            .map_err(|_| IpcError::storage("HKDF 域 5 派生分组封装密钥失败"))?;
        Ok(out)
    }

    /// 冷块持久化编码（`version || epoch_be || key`），调用方经 `ColdStore` 加密落盘。
    pub fn encode_storage(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SHARE_GROUP_KEY_STORAGE_LEN));
        out.push(SHARE_GROUP_KEY_STORAGE_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.key[..]);
        out
    }

    /// 从冷块明文载荷恢复 `ShareGroupKey`（校验版本与长度）。
    pub fn decode_storage(bytes: &[u8]) -> Result<Self, IpcError> {
        if bytes.len() != SHARE_GROUP_KEY_STORAGE_LEN {
            return Err(validation_error(
                "ShareGroupKey 冷块载荷长度非法",
                "SHARE_GROUP_KEY_STORAGE_INVALID",
            ));
        }
        if bytes[0] != SHARE_GROUP_KEY_STORAGE_VERSION {
            return Err(validation_error(
                "ShareGroupKey 冷块载荷版本不受支持",
                "SHARE_GROUP_KEY_STORAGE_VERSION_UNSUPPORTED",
            ));
        }
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&bytes[1..9]);
        let epoch = u64::from_be_bytes(epoch_bytes);
        if epoch == 0 {
            return Err(validation_error(
                "ShareGroupKey 轮次不得为 0",
                "SHARE_GROUP_KEY_STORAGE_INVALID",
            ));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes[9..9 + KEY_LEN]);
        Ok(Self {
            key: Zeroizing::new(key),
            epoch,
        })
    }
}

/// 成员密钥信封：非对称封装头 + 受 AEAD 保护的分组密钥密文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGroupMemberEnvelope {
    pub share_group_id: String,
    pub member_id: String,
    pub role: ShareGroupRole,
    pub key_epoch: u64,
    pub kem_alg: String,
    pub recipient_pubkey_b64: String,
    pub ephemeral_pubkey_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_kem_ciphertext_b64: Option<String>,
}

/// 创建/轮换时描述单个成员的入参（纯值对象）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGroupMemberSpec {
    pub member_id: String,
    pub role: ShareGroupRole,
    pub recipient_pubkey_b64: String,
}

/// 成员信封非对称头字段校验（不涉及密钥材料）。
pub fn validate_envelope_header(envelope: &ShareGroupMemberEnvelope) -> Result<(), IpcError> {
    if envelope.share_group_id.trim().is_empty()
        || envelope.member_id.trim().is_empty()
        || envelope.recipient_pubkey_b64.trim().is_empty()
        || envelope.ephemeral_pubkey_b64.trim().is_empty()
        || envelope.nonce_b64.trim().is_empty()
        || envelope.wrapped_key_b64.trim().is_empty()
    {
        return Err(validation_error(
            "ShareGroup 成员信封缺少必要字段",
            "SHARE_GROUP_ENVELOPE_INVALID",
        ));
    }
    if envelope.key_epoch == 0 {
        return Err(validation_error(
            "ShareGroup 成员信封轮次不得为 0",
            "SHARE_GROUP_ENVELOPE_INVALID",
        ));
    }
    match envelope.kem_alg.as_str() {
        KEM_ALG_X25519_ED25519_V1 => {
            if envelope.pqc_kem_ciphertext_b64.is_some() {
                return Err(validation_error(
                    "kem_alg=x25519-ed25519-v1 不得携带 PQC 密文字段",
                    "SHARE_GROUP_KEM_ALG_INVALID",
                ));
            }
        }
        KEM_ALG_XWING_MLKEM768_X25519 => {
            let pk_bytes = BASE64_STD
                .decode(envelope.recipient_pubkey_b64.trim().as_bytes())
                .map_err(|_| {
                    validation_error(
                        "X-Wing recipient_pubkey_b64 Base64 解码失败",
                        "SHARE_GROUP_XWING_PK_LEN_INVALID",
                    )
                })?;
            let ct_bytes = match envelope.pqc_kem_ciphertext_b64.as_deref() {
                Some(raw) => Some(BASE64_STD.decode(raw.trim().as_bytes()).map_err(|_| {
                    validation_error(
                        "X-Wing pqc_kem_ciphertext_b64 Base64 解码失败",
                        "SHARE_GROUP_XWING_CT_LEN_INVALID",
                    )
                })?),
                None => None,
            };
            validate_xwing_material(Some(&pk_bytes), ct_bytes.as_deref(), None)?;
        }
        KEM_ALG_X25519_MLKEM768 => {}
        _ => {
            return Err(validation_error(
                "ShareGroup 成员信封 kem_alg 不受支持",
                "SHARE_GROUP_KEM_ALG_INVALID",
            ));
        }
    }
    Ok(())
}

fn validation_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn validate_salt(hkdf_salt: &[u8]) -> Result<(), IpcError> {
    if hkdf_salt.is_empty() {
        return Err(validation_error(
            "HKDF 盐不得为空",
            "SHARE_GROUP_HKDF_SALT_INVALID",
        ));
    }
    Ok(())
}

fn validate_members(members: &[ShareGroupMemberSpec]) -> Result<(), IpcError> {
    if members.is_empty() {
        return Err(validation_error(
            "ShareGroup 至少需要一名成员",
            "SHARE_GROUP_MEMBERS_REQUIRED",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut owners = 0usize;
    for member in members {
        let id = member.member_id.trim();
        if id.is_empty() || member.recipient_pubkey_b64.trim().is_empty() {
            return Err(validation_error(
                "ShareGroup 成员 ID 与公钥不得为空",
                "SHARE_GROUP_MEMBER_INVALID",
            ));
        }
        if !seen.insert(id.to_string()) {
            return Err(validation_error(
                "ShareGroup 成员 ID 重复",
                "SHARE_GROUP_MEMBER_DUPLICATE",
            ));
        }
        if member.role == ShareGroupRole::Owner {
            owners += 1;
        }
    }
    if owners == 0 {
        return Err(validation_error(
            "ShareGroup 至少需要一名 owner 成员",
            "SHARE_GROUP_OWNER_REQUIRED",
        ));
    }
    Ok(())
}

fn envelope_aad(
    share_group_id: &str,
    member_id: &str,
    role: ShareGroupRole,
    key_epoch: u64,
    kem_alg: &str,
    recipient_pubkey_b64: &str,
    ephemeral_pubkey_b64: &str,
    pqc_kem_ciphertext_b64: &str,
) -> Vec<u8> {
    format!(
        "av.share_group.envelope.v1|{share_group_id}|{member_id}|{}|{key_epoch}|{kem_alg}|{recipient_pubkey_b64}|{ephemeral_pubkey_b64}|{pqc_kem_ciphertext_b64}",
        role.as_str()
    )
    .into_bytes()
}

impl ShareGroupKey {
    /// 为指定成员生成角色信封（默认 `x25519-ed25519-v1`；可显式预留 `x25519-mlkem768` PQC 槽）。
    pub fn wrap_member_envelope(
        &self,
        share_group_id: &str,
        member_id: &str,
        role: ShareGroupRole,
        recipient_pubkey_b64: &str,
        hkdf_salt: &[u8],
        kem_alg: Option<&str>,
        pqc_kem_ciphertext_b64: Option<String>,
    ) -> Result<ShareGroupMemberEnvelope, IpcError> {
        let group_id = share_group_id.trim();
        let member = member_id.trim();
        let recipient = recipient_pubkey_b64.trim();
        if group_id.is_empty() || member.is_empty() || recipient.is_empty() {
            return Err(validation_error(
                "ShareGroup 信封组 ID / 成员 ID / 接收方公钥不得为空",
                "SHARE_GROUP_ENVELOPE_INVALID",
            ));
        }
        let kem_alg = kem_alg.unwrap_or(KEM_ALG_X25519_ED25519_V1);
        if kem_alg == KEM_ALG_X25519_ED25519_V1 && pqc_kem_ciphertext_b64.is_some() {
            return Err(validation_error(
                "kem_alg=x25519-ed25519-v1 不得携带 PQC 密文字段",
                "SHARE_GROUP_KEM_ALG_INVALID",
            ));
        }
        if kem_alg != KEM_ALG_X25519_ED25519_V1 && !is_supported_pqc_kem_alg(kem_alg) {
            return Err(validation_error(
                "ShareGroup 成员信封 kem_alg 不受支持",
                "SHARE_GROUP_KEM_ALG_INVALID",
            ));
        }
        if kem_alg == KEM_ALG_XWING_MLKEM768_X25519 {
            let pk_bytes = BASE64_STD.decode(recipient.as_bytes()).map_err(|_| {
                validation_error(
                    "X-Wing recipient_pubkey_b64 Base64 解码失败",
                    "SHARE_GROUP_XWING_PK_LEN_INVALID",
                )
            })?;
            let ct_bytes = match pqc_kem_ciphertext_b64.as_deref() {
                Some(raw) => Some(BASE64_STD.decode(raw.trim().as_bytes()).map_err(|_| {
                    validation_error(
                        "X-Wing pqc_kem_ciphertext_b64 Base64 解码失败",
                        "SHARE_GROUP_XWING_CT_LEN_INVALID",
                    )
                })?),
                None => None,
            };
            validate_xwing_material(Some(&pk_bytes), ct_bytes.as_deref(), None)?;
        }

        let ephemeral_bytes = crypto::random_bytes::<KEY_LEN>()
            .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
        let ephemeral_pubkey_b64 = BASE64_STD.encode(ephemeral_bytes);

        let aad = envelope_aad(
            group_id,
            member,
            role,
            self.epoch,
            kem_alg,
            recipient,
            &ephemeral_pubkey_b64,
            pqc_kem_ciphertext_b64.as_deref().unwrap_or(""),
        );
        let wrap_key = self.derive_wrap_key(hkdf_salt)?;
        let sealed = crypto::seal(&wrap_key, &aad, &self.key[..])
            .map_err(|err| IpcError::storage(format!("封装 ShareGroupKey 失败: {err}")))?;
        let nonce_b64 = BASE64_STD.encode(&sealed[..crypto::NONCE_LEN]);

        Ok(ShareGroupMemberEnvelope {
            share_group_id: group_id.to_string(),
            member_id: member.to_string(),
            role,
            key_epoch: self.epoch,
            kem_alg: kem_alg.to_string(),
            recipient_pubkey_b64: recipient.to_string(),
            ephemeral_pubkey_b64,
            nonce_b64,
            wrapped_key_b64: BASE64_STD.encode(&sealed),
            pqc_kem_ciphertext_b64,
        })
    }

    /// 用候选 `ShareGroupKey` 解开成员信封，返回其中封装的组密钥（校验轮次与密文一致性）。
    pub fn unwrap_member_envelope(
        &self,
        envelope: &ShareGroupMemberEnvelope,
        hkdf_salt: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, IpcError> {
        validate_envelope_header(envelope)?;
        if envelope.key_epoch != self.epoch {
            return Err(validation_error(
                "ShareGroup 信封轮次与候选密钥不一致",
                "SHARE_GROUP_KEY_EPOCH_MISMATCH",
            ));
        }
        let sealed = BASE64_STD
            .decode(envelope.wrapped_key_b64.trim().as_bytes())
            .map_err(|_| {
                validation_error(
                    "ShareGroup 信封 wrapped_key_b64 损坏",
                    "SHARE_GROUP_ENVELOPE_UNWRAP_FAILED",
                )
            })?;
        if sealed.len() < crypto::NONCE_LEN + crypto::TAG_LEN + KEY_LEN {
            return Err(validation_error(
                "ShareGroup 信封密文长度非法",
                "SHARE_GROUP_ENVELOPE_UNWRAP_FAILED",
            ));
        }
        let aad = envelope_aad(
            envelope.share_group_id.trim(),
            envelope.member_id.trim(),
            envelope.role,
            envelope.key_epoch,
            &envelope.kem_alg,
            envelope.recipient_pubkey_b64.trim(),
            envelope.ephemeral_pubkey_b64.trim(),
            envelope.pqc_kem_ciphertext_b64.as_deref().unwrap_or(""),
        );
        let wrap_key = self.derive_wrap_key(hkdf_salt)?;
        let plaintext = crypto::open(&wrap_key, &aad, &sealed).map_err(|_| {
            validation_error(
                "ShareGroup 信封无法用该组密钥解开（旧密钥或被篡改）",
                "SHARE_GROUP_ENVELOPE_UNWRAP_FAILED",
            )
        })?;
        if plaintext.len() != KEY_LEN {
            return Err(validation_error(
                "ShareGroup 信封解封载荷长度非法",
                "SHARE_GROUP_ENVELOPE_UNWRAP_FAILED",
            ));
        }
        if plaintext.as_slice() != &self.key[..] {
            return Err(validation_error(
                "ShareGroup 信封内容与候选组密钥不一致",
                "SHARE_GROUP_ENVELOPE_UNWRAP_FAILED",
            ));
        }
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(&plaintext);
        Ok(out)
    }
}

/// 创建家庭共享组：生成独立 `ShareGroupKey`（epoch 1）并为全部成员封装角色信封。
pub fn create_share_group(
    share_group_id: &str,
    members: &[ShareGroupMemberSpec],
    hkdf_salt: &[u8],
) -> Result<(ShareGroupKey, Vec<ShareGroupMemberEnvelope>), IpcError> {
    let group_id = share_group_id.trim();
    if group_id.is_empty() {
        return Err(validation_error(
            "share_group_id 不得为空",
            "SHARE_GROUP_ID_INVALID",
        ));
    }
    validate_salt(hkdf_salt)?;
    validate_members(members)?;
    let key = ShareGroupKey::generate(1)?;
    let mut envelopes = Vec::with_capacity(members.len());
    for member in members {
        envelopes.push(key.wrap_member_envelope(
            group_id,
            member.member_id.trim(),
            member.role,
            member.recipient_pubkey_b64.trim(),
            hkdf_salt,
            Some(KEM_ALG_X25519_ED25519_V1),
            None,
        )?);
    }
    Ok((key, envelopes))
}

/// 成员移出后自动轮换：生成 `key_epoch + 1` 的新组密钥并仅为剩余成员重封信封。
pub fn rotate_share_group_key(
    share_group_id: &str,
    current: &ShareGroupKey,
    removed_member_id: &str,
    remaining_members: &[ShareGroupMemberSpec],
    hkdf_salt: &[u8],
) -> Result<(ShareGroupKey, Vec<ShareGroupMemberEnvelope>), IpcError> {
    let group_id = share_group_id.trim();
    if group_id.is_empty() {
        return Err(validation_error(
            "share_group_id 不得为空",
            "SHARE_GROUP_ID_INVALID",
        ));
    }
    let removed = removed_member_id.trim();
    if removed.is_empty() {
        return Err(validation_error(
            "removed_member_id 不得为空",
            "SHARE_GROUP_MEMBER_INVALID",
        ));
    }
    validate_salt(hkdf_salt)?;
    validate_members(remaining_members)?;
    if remaining_members.iter().any(|m| m.member_id.trim() == removed) {
        return Err(validation_error(
            "被移出成员不得出现在剩余成员列表中",
            "SHARE_GROUP_REMOVED_MEMBER_STILL_PRESENT",
        ));
    }
    let next_epoch = current
        .epoch
        .checked_add(1)
        .ok_or_else(|| validation_error("ShareGroup 轮次溢出", "SHARE_GROUP_EPOCH_OVERFLOW"))?;
    let next_key = ShareGroupKey::generate(next_epoch)?;
    let mut envelopes = Vec::with_capacity(remaining_members.len());
    for member in remaining_members {
        envelopes.push(next_key.wrap_member_envelope(
            group_id,
            member.member_id.trim(),
            member.role,
            member.recipient_pubkey_b64.trim(),
            hkdf_salt,
            Some(KEM_ALG_X25519_ED25519_V1),
            None,
        )?);
    }
    Ok((next_key, envelopes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(id: &str, role: ShareGroupRole, tag: &str) -> ShareGroupMemberSpec {
        ShareGroupMemberSpec {
            member_id: id.to_string(),
            role,
            recipient_pubkey_b64: BASE64_STD.encode(format!("pubkey-{tag}-synthetic")),
        }
    }

    fn three_members() -> Vec<ShareGroupMemberSpec> {
        vec![
            member("m_owner", ShareGroupRole::Owner, "owner"),
            member("m_editor", ShareGroupRole::Editor, "editor"),
            member("m_viewer", ShareGroupRole::Viewer, "viewer"),
        ]
    }

    #[test]
    fn share_group_roles_default_kem_and_hkdf_domain5_roundtrip() {
        assert_eq!(HKDF_DOMAIN_SHARE_GROUP, b"av.v1.share_group");
        let salt = [0x42u8; 16];
        let (key, envelopes) =
            create_share_group("sg_family_01", &three_members(), &salt).unwrap();
        assert_eq!(key.epoch(), 1);
        assert_eq!(envelopes.len(), 3);
        assert_eq!(envelopes[0].role, ShareGroupRole::Owner);
        assert_eq!(envelopes[1].role, ShareGroupRole::Editor);
        assert_eq!(envelopes[2].role, ShareGroupRole::Viewer);
        for envelope in &envelopes {
            assert_eq!(envelope.kem_alg, KEM_ALG_X25519_ED25519_V1);
            assert_eq!(envelope.key_epoch, 1);
            assert!(envelope.pqc_kem_ciphertext_b64.is_none());
            let opened = key.unwrap_member_envelope(envelope, &salt).unwrap();
            assert_eq!(&opened[..], &key.key[..]);
        }
        assert_eq!(
            serde_json::to_value(ShareGroupRole::Owner).unwrap(),
            serde_json::json!("owner")
        );
        assert_eq!(
            serde_json::to_value(ShareGroupRole::Editor).unwrap(),
            serde_json::json!("editor")
        );
        assert_eq!(
            serde_json::to_value(ShareGroupRole::Viewer).unwrap(),
            serde_json::json!("viewer")
        );

        // 不同盐派生的封装密钥不同，错误盐无法解开信封。
        let other_salt = [0x24u8; 16];
        let wrong = key.unwrap_member_envelope(&envelopes[0], &other_salt).unwrap_err();
        assert!(wrong
            .detail
            .unwrap_or_default()
            .contains("SHARE_GROUP_ENVELOPE_UNWRAP_FAILED"));
    }

    #[test]
    fn share_group_rotation_on_member_removal_enforces_forward_secrecy() {
        let salt = [0x7au8; 16];
        let members = three_members();
        let (old_key, old_envelopes) =
            create_share_group("sg_family_02", &members, &salt).unwrap();
        let remaining: Vec<ShareGroupMemberSpec> = members
            .iter()
            .filter(|m| m.member_id != "m_editor")
            .cloned()
            .collect();
        let (new_key, new_envelopes) = rotate_share_group_key(
            "sg_family_02",
            &old_key,
            "m_editor",
            &remaining,
            &salt,
        )
        .unwrap();
        assert_eq!(old_key.epoch(), 1);
        assert_eq!(new_key.epoch(), 2);
        assert_eq!(new_envelopes.len(), 2);
        assert!(new_envelopes.iter().all(|e| e.member_id != "m_editor"));
        assert!(new_envelopes.iter().all(|e| e.key_epoch == 2));

        // 旧密钥无法解开新轮换信封（前向保密）。
        for envelope in &new_envelopes {
            let err = old_key.unwrap_member_envelope(envelope, &salt).unwrap_err();
            let detail = err.detail.unwrap_or_default();
            assert!(
                detail.contains("SHARE_GROUP_KEY_EPOCH_MISMATCH")
                    || detail.contains("SHARE_GROUP_ENVELOPE_UNWRAP_FAILED"),
                "unexpected detail: {detail}"
            );
            let opened = new_key.unwrap_member_envelope(envelope, &salt).unwrap();
            assert_eq!(&opened[..], &new_key.key[..]);
        }
        // 新密钥也无法解开旧轮次信封。
        assert!(new_key
            .unwrap_member_envelope(&old_envelopes[0], &salt)
            .is_err());
        // 被移出成员不得留在剩余成员中。
        assert!(rotate_share_group_key(
            "sg_family_02",
            &old_key,
            "m_editor",
            &members,
            &salt
        )
        .is_err());
    }

    #[test]
    fn share_group_pqc_slot_is_reserved_and_losslessly_serialized() {
        let salt = [0x19u8; 16];
        let (key, _) = create_share_group("sg_pqc", &three_members(), &salt).unwrap();
        let reserved = BASE64_STD.encode(b"synthetic-pqc-kem-ciphertext-slot");
        let envelope = key
            .wrap_member_envelope(
                "sg_pqc",
                "m_owner",
                ShareGroupRole::Owner,
                &BASE64_STD.encode(b"synthetic-owner-pubkey"),
                &salt,
                Some(KEM_ALG_X25519_MLKEM768),
                Some(reserved.clone()),
            )
            .unwrap();
        assert_eq!(envelope.kem_alg, KEM_ALG_X25519_MLKEM768);
        assert_eq!(envelope.pqc_kem_ciphertext_b64.as_deref(), Some(reserved.as_str()));

        let json = serde_json::to_string(&envelope).unwrap();
        let decoded: ShareGroupMemberEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, envelope);
        assert!(decoded.pqc_kem_ciphertext_b64.is_some());
        let opened = key.unwrap_member_envelope(&decoded, &salt).unwrap();
        assert_eq!(&opened[..], &key.key[..]);

        // 默认算法不得混入 PQC 密文字段。
        assert!(key
            .wrap_member_envelope(
                "sg_pqc",
                "m_owner",
                ShareGroupRole::Owner,
                &BASE64_STD.encode(b"synthetic-owner-pubkey"),
                &salt,
                Some(KEM_ALG_X25519_ED25519_V1),
                Some(reserved),
            )
            .is_err());
        // 未知算法拒绝。
        assert!(key
            .wrap_member_envelope(
                "sg_pqc",
                "m_owner",
                ShareGroupRole::Owner,
                &BASE64_STD.encode(b"synthetic-owner-pubkey"),
                &salt,
                Some("rsa-oaep-v1"),
                None,
            )
            .is_err());
    }

    #[test]
    fn share_group_key_storage_roundtrip_and_validation() {
        let key = ShareGroupKey::generate(3).unwrap();
        let encoded = key.encode_storage();
        let restored = ShareGroupKey::decode_storage(&encoded).unwrap();
        assert_eq!(restored.epoch(), 3);
        assert_eq!(&restored.key[..], &key.key[..]);
        assert!(ShareGroupKey::decode_storage(&encoded[..encoded.len() - 1]).is_err());
        let mut bad_version = encoded.to_vec();
        bad_version[0] = 9;
        assert!(ShareGroupKey::decode_storage(&bad_version).is_err());
    }

    #[test]
    fn share_group_xwing_primary_slot_roundtrip_and_rejects_malformed_material() {
        let salt = [0x29u8; 16];
        let (key, _) = create_share_group("sg_xwing", &three_members(), &salt).unwrap();
        let xwing_pk_b64 = BASE64_STD.encode([0x5au8; XWING_PK_LEN]);
        let xwing_ct_b64 = BASE64_STD.encode([0xa5u8; XWING_CT_LEN]);

        let envelope = key
            .wrap_member_envelope(
                "sg_xwing",
                "m_owner",
                ShareGroupRole::Owner,
                &xwing_pk_b64,
                &salt,
                Some(KEM_ALG_XWING_MLKEM768_X25519),
                Some(xwing_ct_b64.clone()),
            )
            .expect("wrap xwing envelope");
        assert_eq!(envelope.kem_alg, KEM_ALG_XWING_MLKEM768_X25519);
        assert_eq!(
            envelope.pqc_kem_ciphertext_b64.as_deref(),
            Some(xwing_ct_b64.as_str())
        );

        let json = serde_json::to_string(&envelope).unwrap();
        let decoded: ShareGroupMemberEnvelope = serde_json::from_str(&json).unwrap();
        validate_envelope_header(&decoded).expect("validate xwing header");
        let opened = key
            .unwrap_member_envelope(&decoded, &salt)
            .expect("unwrap xwing envelope");
        assert_eq!(&opened[..], &key.key[..]);

        // 畸形长度（32 B）的 X-Wing 密文在头校验与解封阶段均必须 Fail-Closed 拒绝。
        let mut bad_ct = decoded.clone();
        bad_ct.pqc_kem_ciphertext_b64 = Some(BASE64_STD.encode([0x11u8; 32]));
        let ct_err = validate_envelope_header(&bad_ct).expect_err("bad xwing ct must fail");
        assert_eq!(
            ct_err.detail.as_deref(),
            Some("SHARE_GROUP_XWING_CT_LEN_INVALID")
        );
        assert!(key.unwrap_member_envelope(&bad_ct, &salt).is_err());

        // 畸形长度（32 B）的 X-Wing 公钥亦必须被硬拒。
        let mut bad_pk = decoded;
        bad_pk.recipient_pubkey_b64 = BASE64_STD.encode([0x22u8; 32]);
        let pk_err = validate_envelope_header(&bad_pk).expect_err("bad xwing pk must fail");
        assert_eq!(
            pk_err.detail.as_deref(),
            Some("SHARE_GROUP_XWING_PK_LEN_INVALID")
        );
    }
}
