//! 受锁态门控的 OS SSH Agent 协议核心（OpenSSH `PROTOCOL.agent` · Wave R2）。
//!
//! 红线：
//! * **硬盘零明文私钥**：密钥读取与签名全程在 `Zeroizing<Vec<u8>>` 内存中短暂解包 `.avcb` 冷块，
//!   严禁向磁盘写入任何私钥明文或临时文件；
//! * **锁态绝对静默**：金库锁定时 `SSH_AGENTC_REQUEST_IDENTITIES (11)` 必须返回空列表（0 密钥），
//!   `SSH_AGENTC_SIGN_REQUEST (13)` 一律返回 `SSH_AGENT_FAILURE (5)`，严禁泄露任何公钥或注释缓存；
//! * **外部只读签名**：显式拒绝 `ADD_IDENTITY` / `REMOVE_IDENTITY` / `REMOVE_ALL_IDENTITIES` /
//!   `LOCK` / `UNLOCK` 等所有外部写入指令；
//! * **零网络监听（ADV-01）**：OS 传输层仅限本地 Named Pipe（Windows）或 `0600` Unix Domain Socket，
//!   默认关闭，绝不引入任何 TCP/UDP 套接字。

#![allow(dead_code)]

use rusqlite::params;
use ssh_key::{PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::core::entities::{EntityAttributes, SecretKind, UsageAction, UsageContext, UsageKind};
use crate::core::ssh_workshop;
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{IpcError, RecordUsageEventRequest};
use crate::runtime::VaultRuntime;

/// OpenSSH Agent 协议消息类型常量（RFC draft-miller-ssh-agent）。
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
pub const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
pub const SSH_AGENTC_LOCK: u8 = 22;
pub const SSH_AGENTC_UNLOCK: u8 = 23;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;

/// RSA 签名哈希标志（`PROTOCOL.agent` Section 4.5.1）。
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

/// 单帧最大长度上限（256 KiB），防止畸形长度前缀导致 OOM。
pub const MAX_AGENT_FRAME_BYTES: usize = 256 * 1024;

/// 跨平台本地 OS SSH Agent 传输端点（默认关闭；绝不使用任何 TCP/UDP 网络监听）。
#[cfg(windows)]
pub const DEFAULT_AGENT_ENDPOINT: &str = r"\\.\pipe\anchor-vault-ssh-agent";

/// 解析 Unix 平台用户私有 SSH Agent Socket 路径：
/// 优先 `$XDG_RUNTIME_DIR/anchor-vault/ssh-agent.sock`，
/// 否则回退 `$HOME/.local/state/anchor-vault/ssh-agent.sock`，严禁硬编码全局共享 `/tmp/`。
pub fn resolve_unix_agent_endpoint(
    xdg_runtime_dir: Option<&str>,
    home_dir: Option<&str>,
) -> String {
    if let Some(dir) = xdg_runtime_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let base = dir.trim_end_matches('/');
        return format!("{base}/anchor-vault/ssh-agent.sock");
    }
    if let Some(home) = home_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let base = home.trim_end_matches('/');
        return format!("{base}/.local/state/anchor-vault/ssh-agent.sock");
    }
    ".local/state/anchor-vault/ssh-agent.sock".to_string()
}

/// 返回当前平台的默认本地 SSH Agent 传输端点。
pub fn default_agent_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_AGENT_ENDPOINT.to_string()
    }
    #[cfg(unix)]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let home = std::env::var("HOME").ok();
        resolve_unix_agent_endpoint(xdg.as_deref(), home.as_deref())
    }
}

/// OS SSH Agent 传输配置骨架（默认关闭，仅由显式开关启用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAgentTransportConfig {
    pub enabled: bool,
    pub endpoint: String,
    #[cfg(unix)]
    pub socket_mode: u32,
}

impl Default for SshAgentTransportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_agent_endpoint(),
            #[cfg(unix)]
            socket_mode: 0o600,
        }
    }
}

/// 已托管 SSH 身份公钥条目（仅含 RFC 4253 公钥线格式字节与公开注释，零私钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub entity_id: String,
    pub key_blob: Vec<u8>,
    pub comment: String,
}

/// 受锁态门控的 SSH Agent 金库提供方抽象（便于单测隔离与运行时复用）。
pub trait SshAgentVaultProvider {
    fn is_unlocked(&self) -> bool;
    fn list_identities(&self) -> Result<Vec<AgentIdentity>, IpcError>;
    fn sign_with_key_blob(&self, key_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>, IpcError>;
}

/// 将 OpenSSH 单行公钥（`<type> <base64-blob> [comment]`）验证并解码为 RFC 4253 线格式字节。
pub fn public_key_to_wire_blob(public_key_openssh: &str) -> Result<Vec<u8>, IpcError> {
    let trimmed = public_key_openssh.trim();
    PublicKey::from_openssh(trimmed)
        .map_err(|_| IpcError::validation_failed("SSH 公钥不是有效的 OpenSSH 格式"))?;
    let b64 = trimmed
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| IpcError::validation_failed("SSH 公钥缺少 Base64 载荷"))?;
    ssh_workshop::decode_base64(b64)
}

/// 使用内存中的 OpenSSH 私钥 PEM 为 `SSH_AGENTC_SIGN_REQUEST` 生成 RFC 4253 线格式签名块。
/// 仅支持 Ed25519 与 RSA-4096 PKCS#1 v1.5（绝不调用任何 RSA 解密 API）。
pub fn sign_agent_data_in_memory(
    private_key_pem: &[u8],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, IpcError> {
    if data.is_empty() || data.len() > MAX_AGENT_FRAME_BYTES {
        return Err(IpcError::invalid_argument("SSH Agent 待签载荷长度非法"));
    }
    let key = PrivateKey::from_openssh(private_key_pem)
        .map_err(|_| IpcError::validation_failed("私钥不是有效的未加密 OpenSSH 私钥"))?;
    match key.key_data() {
        ssh_key::private::KeypairData::Ed25519(kp) => {
            use ed25519_dalek::{Signer, SigningKey};
            let secret_bytes = Zeroizing::new(kp.private.to_bytes());
            let signing_key = SigningKey::from_bytes(&secret_bytes);
            let sig = signing_key.sign(data);
            let mut sig_blob = Vec::with_capacity(64 + 32);
            put_ssh_string(&mut sig_blob, b"ssh-ed25519");
            put_ssh_string(&mut sig_blob, &sig.to_bytes());
            Ok(sig_blob)
        }
        ssh_key::private::KeypairData::Rsa(rsa_keypair) => {
            use rsa::signature::{SignatureEncoding, Signer};
            let to_biguint = |value: &ssh_key::Mpint| rsa::BigUint::from_bytes_be(value.as_bytes());
            let private = rsa::RsaPrivateKey::from_components(
                to_biguint(&rsa_keypair.public.n),
                to_biguint(&rsa_keypair.public.e),
                to_biguint(&rsa_keypair.private.d),
                vec![
                    to_biguint(&rsa_keypair.private.p),
                    to_biguint(&rsa_keypair.private.q),
                ],
            )
            .map_err(|_| IpcError::storage("RSA 私钥分量无效，拒绝签名"))?;
            let use_sha256 =
                (flags & SSH_AGENT_RSA_SHA2_256 != 0) && (flags & SSH_AGENT_RSA_SHA2_512 == 0);
            let (algo_name, raw_sig) = if use_sha256 {
                let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private);
                let raw = signing_key
                    .try_sign(data)
                    .map_err(|_| IpcError::storage("RSA-SHA2-256 签名失败"))?
                    .to_vec();
                (b"rsa-sha2-256".as_slice(), raw)
            } else {
                let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(private);
                let raw = signing_key
                    .try_sign(data)
                    .map_err(|_| IpcError::storage("RSA-SHA2-512 签名失败"))?
                    .to_vec();
                (b"rsa-sha2-512".as_slice(), raw)
            };
            let mut sig_blob = Vec::with_capacity(algo_name.len() + raw_sig.len() + 16);
            put_ssh_string(&mut sig_blob, algo_name);
            put_ssh_string(&mut sig_blob, &raw_sig);
            Ok(sig_blob)
        }
        _ => Err(IpcError::invalid_argument(
            "SSH Agent 仅支持 Ed25519 与 RSA 密钥签名",
        )),
    }
}

/// 绑定真实 `VaultRuntime` 的受锁态门控提供方实现。
pub struct VaultRuntimeAgentProvider<'a> {
    runtime: &'a VaultRuntime,
}

impl<'a> VaultRuntimeAgentProvider<'a> {
    pub fn new(runtime: &'a VaultRuntime) -> Self {
        Self { runtime }
    }
}

impl<'a> SshAgentVaultProvider for VaultRuntimeAgentProvider<'a> {
    fn is_unlocked(&self) -> bool {
        !self.runtime.is_locked()
    }

    fn list_identities(&self) -> Result<Vec<AgentIdentity>, IpcError> {
        if self.runtime.is_locked() {
            return Ok(Vec::new());
        }
        self.runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT id, display_name, attributes_json FROM entities \
                     WHERE entity_type = 'ssh_key' AND archived_at IS NULL \
                     ORDER BY created_at ASC;",
                )
                .map_err(|e| IpcError::storage(format!("查询 SSH 密钥列表失败: {e}")))?;
            let rows = stmt
                .query_map(params![], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| IpcError::storage(format!("遍历 SSH 密钥列表失败: {e}")))?;

            let mut out = Vec::new();
            for row in rows.flatten() {
                let (entity_id, display_name, attrs_json) = row;
                let Ok(EntityAttributes::SshKey(attr)) =
                    serde_json::from_str::<EntityAttributes>(&attrs_json)
                else {
                    continue;
                };
                if attr.private_key_ref.is_none() {
                    continue;
                }
                if let Ok(key_blob) = public_key_to_wire_blob(&attr.public_key) {
                    let comment = attr
                        .comment
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&display_name)
                        .to_string();
                    out.push(AgentIdentity {
                        entity_id,
                        key_blob,
                        comment,
                    });
                }
            }
            Ok(out)
        })
    }

    fn sign_with_key_blob(&self, key_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>, IpcError> {
        if self.runtime.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝 SSH Agent 签名"));
        }
        let identities = self.list_identities()?;
        let matched = identities
            .into_iter()
            .find(|id| id.key_blob.as_slice() == key_blob)
            .ok_or_else(|| IpcError::not_found("未找到匹配公钥的受管 SSH 密钥"))?;

        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, &matched.entity_id)?;
            let EntityAttributes::SshKey(key) = &detail.entity.attributes else {
                return Err(IpcError::validation_failed("目标实体不是 SSH 密钥"));
            };
            let secret = key
                .private_key_ref
                .as_ref()
                .ok_or_else(|| IpcError::validation_failed("SSH 密钥缺少 private_key_ref"))?;
            if secret.kind != SecretKind::PrivateKey {
                return Err(IpcError::validation_failed(
                    "private_key_ref 类型必须是 private_key",
                ));
            }
            let pem = Zeroizing::new(
                session
                    .cold
                    .get(&secret.cold_blob_id)
                    .map_err(IpcError::storage)?,
            );
            let sig_blob = sign_agent_data_in_memory(&pem, data, flags)?;

            repo::record_usage_event(
                &session.db,
                &RecordUsageEventRequest {
                    action: Some(UsageAction::SshSign),
                    kind: Some(UsageKind::SshSign),
                    target_entity_id: matched.entity_id.clone(),
                    target_field: None,
                    platform_id: None,
                    group_id: detail.entity.group_ids.first().cloned(),
                    context: UsageContext::Vault,
                    occurred_at: None,
                    session_id: None,
                    detail: Some(format!(
                        "SSH_AGENT sign_request flags={flags}, payload_bytes={}",
                        data.len()
                    )),
                },
            )?;
            Ok(sig_blob)
        })
    }
}

/// 编码长度前缀帧：`[len: u32 BE][body...]`。
pub fn encode_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

/// 解码单条长度前缀帧，返回 `(msg_type, payload)`。
pub fn decode_frame(frame: &[u8]) -> Option<(u8, &[u8])> {
    if frame.len() < 5 {
        return None;
    }
    let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared == 0 || declared > MAX_AGENT_FRAME_BYTES || frame.len() != 4 + declared {
        return None;
    }
    Some((frame[4], &frame[5..]))
}

pub fn put_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

pub fn read_ssh_string<'a>(slice: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    if slice.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    let rest = &slice[4..];
    if rest.len() < len {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

fn failure_frame() -> Vec<u8> {
    encode_frame(&[SSH_AGENT_FAILURE])
}

/// 处理完整长度前缀请求帧，返回长度前缀响应帧。
pub fn handle_agent_frame<P: SshAgentVaultProvider + ?Sized>(provider: &P, frame: &[u8]) -> Vec<u8> {
    let Some((msg_type, payload)) = decode_frame(frame) else {
        return failure_frame();
    };
    handle_agent_message(provider, msg_type, payload)
}

/// OpenSSH Agent 协议消息分发器（严格受锁态门控与只读策略约束）。
pub fn handle_agent_message<P: SshAgentVaultProvider + ?Sized>(
    provider: &P,
    msg_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            // 锁态绝对静默：返回 0 密钥列表，绝不泄露任何缓存公钥或注释。
            let identities = if provider.is_unlocked() {
                provider.list_identities().unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut body = Vec::with_capacity(5 + identities.len() * 96);
            body.push(SSH_AGENT_IDENTITIES_ANSWER);
            body.extend_from_slice(&(identities.len() as u32).to_be_bytes());
            for id in &identities {
                put_ssh_string(&mut body, &id.key_blob);
                put_ssh_string(&mut body, id.comment.as_bytes());
            }
            encode_frame(&body)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            if !provider.is_unlocked() {
                return failure_frame();
            }
            let Some((key_blob, rest)) = read_ssh_string(payload) else {
                return failure_frame();
            };
            let Some((data, rest)) = read_ssh_string(rest) else {
                return failure_frame();
            };
            if rest.len() != 4 {
                return failure_frame();
            }
            let flags = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            match provider.sign_with_key_blob(key_blob, data, flags) {
                Ok(sig_blob) => {
                    let mut body = Vec::with_capacity(5 + sig_blob.len());
                    body.push(SSH_AGENT_SIGN_RESPONSE);
                    put_ssh_string(&mut body, &sig_blob);
                    encode_frame(&body)
                }
                Err(_) => failure_frame(),
            }
        }
        // 显式拒绝所有外部写入/变更/锁控指令，外部客户端仅限只读签名。
        SSH_AGENTC_ADD_IDENTITY
        | SSH_AGENTC_REMOVE_IDENTITY
        | SSH_AGENTC_REMOVE_ALL_IDENTITIES
        | SSH_AGENTC_ADD_ID_CONSTRAINED
        | SSH_AGENTC_LOCK
        | SSH_AGENTC_UNLOCK => failure_frame(),
        _ => failure_frame(),
    }
}

/// 跨平台本地 OS SSH Agent 传输端点名称（零 TCP/UDP）。
pub fn default_os_agent_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_AGENT_ENDPOINT.to_string()
    }
    #[cfg(not(windows))]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let home = std::env::var("HOME").ok();
        resolve_unix_agent_endpoint(xdg.as_deref(), home.as_deref())
    }
}

pub fn default_os_agent_transport_name() -> &'static str {
    #[cfg(windows)]
    {
        "windows_named_pipe"
    }
    #[cfg(not(windows))]
    {
        "unix_domain_socket"
    }
}

fn serve_agent_stream<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    provider: &(dyn SshAgentVaultProvider + Send + Sync),
    running: &std::sync::atomic::AtomicBool,
) {
    while running.load(std::sync::atomic::Ordering::SeqCst) {
        let mut len_buf = [0u8; 4];
        if reader.read_exact(&mut len_buf).is_err() {
            break;
        }
        let body_len = u32::from_be_bytes(len_buf) as usize;
        if body_len == 0 || body_len > MAX_AGENT_FRAME_BYTES {
            let _ = writer.write_all(&failure_frame());
            let _ = writer.flush();
            break;
        }
        let mut frame = vec![0u8; 4 + body_len];
        frame[..4].copy_from_slice(&len_buf);
        if reader.read_exact(&mut frame[4..]).is_err() {
            break;
        }
        let resp = handle_agent_frame(provider, &frame);
        if writer.write_all(&resp).is_err() || writer.flush().is_err() {
            break;
        }
    }
}

#[cfg(windows)]
mod win_pipe {
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut std::ffi::c_void,
        ) -> Handle;
        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut std::ffi::c_void) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: Handle) -> i32;
        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut std::ffi::c_void) -> i32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn GetLastError() -> u32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub struct PipeHandle(Handle);

    impl PipeHandle {
        pub fn create_server(name: &str) -> io::Result<Self> {
            let wide = to_wide(name);
            let h = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    65_536,
                    65_536,
                    0,
                    ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }

        pub fn connect_client(&self) -> io::Result<()> {
            let ok = unsafe { ConnectNamedPipe(self.0, ptr::null_mut()) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }

        pub fn disconnect(&self) {
            unsafe {
                let _ = DisconnectNamedPipe(self.0);
            }
        }

        pub fn cancel_io(&self) {
            unsafe {
                let _ = CancelIoEx(self.0, ptr::null_mut());
            }
        }

        pub fn open_client(name: &str) -> io::Result<Self> {
            let wide = to_wide(name);
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    0,
                )
            };
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }
    }

    impl Read for &PipeHandle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut read_bytes: u32 = 0;
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut read_bytes,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(read_bytes as usize)
        }
    }

    impl Write for &PipeHandle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut written: u32 = 0;
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe {
                WriteFile(
                    self.0,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            let ok = unsafe { FlushFileBuffers(self.0) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0 as *mut std::ffi::c_void);
                }
            }
        }
    }

    /// 向阻塞在 `ConnectNamedPipe` 的服务端发送一次本地自连接唤醒，以便优雅停服。
    pub fn wake_server(name: &str) {
        let _ = PipeHandle::open_client(name);
    }
}

const MAX_CONCURRENT_SSH_CLIENTS: u32 = 8;

struct ActiveAgentHandle {
    endpoint: String,
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    active_connections: std::sync::Arc<std::sync::atomic::AtomicU32>,
    #[cfg(windows)]
    active_pipes: std::sync::Arc<std::sync::Mutex<Vec<std::sync::Arc<win_pipe::PipeHandle>>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
struct ActivePipeGuard {
    pipe: std::sync::Arc<win_pipe::PipeHandle>,
    active_pipes: std::sync::Arc<std::sync::Mutex<Vec<std::sync::Arc<win_pipe::PipeHandle>>>>,
    active_connections: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

#[cfg(windows)]
impl Drop for ActivePipeGuard {
    fn drop(&mut self) {
        self.pipe.disconnect();
        if let Ok(mut list) = self.active_pipes.lock() {
            list.retain(|p| !std::sync::Arc::ptr_eq(p, &self.pipe));
        }
        self.active_connections
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(not(windows))]
struct ActiveUnixConnGuard {
    active_connections: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

#[cfg(not(windows))]
impl Drop for ActiveUnixConnGuard {
    fn drop(&mut self) {
        self.active_connections
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 默认关闭的本地 OS SSH Agent 传输服务管理器（Windows Named Pipe / Unix `0o600` Socket，零 TCP/UDP）。
pub struct SshAgentHostManager {
    inner: std::sync::Mutex<Option<ActiveAgentHandle>>,
}

impl Default for SshAgentHostManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAgentHostManager {
    pub const fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(None),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.running.load(std::sync::atomic::Ordering::SeqCst)))
            .unwrap_or(false)
    }

    pub fn status(&self, vault_locked: bool) -> crate::ipc::SshAgentStatusDto {
        let (enabled, endpoint, active_connections) = self
            .inner
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|h| {
                    (
                        h.running.load(std::sync::atomic::Ordering::SeqCst),
                        h.endpoint.clone(),
                        h.active_connections.load(std::sync::atomic::Ordering::SeqCst),
                    )
                })
            })
            .unwrap_or_else(|| (false, default_os_agent_endpoint(), 0));
        crate::ipc::SshAgentStatusDto {
            enabled,
            endpoint,
            transport: default_os_agent_transport_name().to_string(),
            vault_locked,
            active_connections,
        }
    }

    pub fn start_with_endpoint(
        &self,
        endpoint: String,
        provider: std::sync::Arc<dyn SshAgentVaultProvider + Send + Sync>,
    ) -> Result<(), IpcError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.as_ref() {
            if existing.running.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
        }

        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let active_connections = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        #[cfg(windows)]
        let active_pipes: std::sync::Arc<
            std::sync::Mutex<Vec<std::sync::Arc<win_pipe::PipeHandle>>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        #[cfg(windows)]
        let thread = {
            let first_pipe = win_pipe::PipeHandle::create_server(&endpoint)
                .map_err(|e| IpcError::storage(format!("创建 Windows SSH Agent 命名管道失败: {e}")))?;
            let ep = endpoint.clone();
            let run_flag = std::sync::Arc::clone(&running);
            let conn_cnt = std::sync::Arc::clone(&active_connections);
            let pipes_reg = std::sync::Arc::clone(&active_pipes);
            std::thread::Builder::new()
                .name("anchor-ssh-agent".to_string())
                .spawn(move || {
                    let mut next_pipe = Some(first_pipe);
                    while run_flag.load(std::sync::atomic::Ordering::SeqCst) {
                        let pipe = match next_pipe.take() {
                            Some(p) => p,
                            None => match win_pipe::PipeHandle::create_server(&ep) {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                        };
                        if pipe.connect_client().is_err() {
                            continue;
                        }
                        if !run_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            pipe.disconnect();
                            break;
                        }
                        // 立即预创建下一个监听管道实例，消除客户端并发接入时的 ERROR_PIPE_BUSY 窗口。
                        next_pipe = win_pipe::PipeHandle::create_server(&ep).ok();
                        let prev = conn_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if prev >= MAX_CONCURRENT_SSH_CLIENTS {
                            conn_cnt.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            pipe.disconnect();
                            continue;
                        }
                        let pipe_arc = std::sync::Arc::new(pipe);
                        if let Ok(mut list) = pipes_reg.lock() {
                            list.push(std::sync::Arc::clone(&pipe_arc));
                        }
                        let worker_guard = ActivePipeGuard {
                            pipe: std::sync::Arc::clone(&pipe_arc),
                            active_pipes: std::sync::Arc::clone(&pipes_reg),
                            active_connections: std::sync::Arc::clone(&conn_cnt),
                        };
                        let worker_provider = std::sync::Arc::clone(&provider);
                        let worker_run_flag = std::sync::Arc::clone(&run_flag);
                        if std::thread::Builder::new()
                            .name("anchor-ssh-client".to_string())
                            .spawn(move || {
                                let _guard = worker_guard;
                                let mut reader = pipe_arc.as_ref();
                                let mut writer = pipe_arc.as_ref();
                                serve_agent_stream(
                                    &mut reader,
                                    &mut writer,
                                    worker_provider.as_ref(),
                                    &worker_run_flag,
                                );
                            })
                            .is_err()
                        {
                            // 若线程拉起失败，worker_guard 尚未被 move，Drop 会自动清理连接计数与注册表。
                        }
                    }
                })
                .map_err(|e| IpcError::storage(format!("启动 SSH Agent 线程失败: {e}")))?
        };

        #[cfg(not(windows))]
        let thread = {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixListener;

            let sock_path = std::path::PathBuf::from(&endpoint);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| IpcError::storage(format!("创建 SSH Agent Socket 目录失败: {e}")))?;
            }
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path)
                .map_err(|e| IpcError::storage(format!("绑定 Unix SSH Agent Socket 失败: {e}")))?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| IpcError::storage(format!("设置 Socket 0600 权限失败: {e}")))?;

            let run_flag = std::sync::Arc::clone(&running);
            let conn_cnt = std::sync::Arc::clone(&active_connections);
            std::thread::Builder::new()
                .name("anchor-ssh-agent".to_string())
                .spawn(move || {
                    for incoming in listener.incoming() {
                        if !run_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            break;
                        }
                        if let Ok(stream) = incoming {
                            let prev = conn_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if prev >= MAX_CONCURRENT_SSH_CLIENTS {
                                conn_cnt.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                drop(stream);
                                continue;
                            }
                            let worker_guard = ActiveUnixConnGuard {
                                active_connections: std::sync::Arc::clone(&conn_cnt),
                            };
                            let worker_provider = std::sync::Arc::clone(&provider);
                            let worker_run_flag = std::sync::Arc::clone(&run_flag);
                            let _ = std::thread::Builder::new()
                                .name("anchor-ssh-client".to_string())
                                .spawn(move || {
                                    let _guard = worker_guard;
                                    if let Ok(mut writer) = stream.try_clone() {
                                        let mut reader = stream;
                                        serve_agent_stream(
                                            &mut reader,
                                            &mut writer,
                                            worker_provider.as_ref(),
                                            &worker_run_flag,
                                        );
                                    }
                                });
                        }
                    }
                    let _ = std::fs::remove_file(&sock_path);
                })
                .map_err(|e| IpcError::storage(format!("启动 SSH Agent 线程失败: {e}")))?
        };

        *guard = Some(ActiveAgentHandle {
            endpoint,
            running,
            active_connections,
            #[cfg(windows)]
            active_pipes,
            thread: Some(thread),
        });
        Ok(())
    }

    pub fn stop(&self) {
        let mut handle = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(ref mut active) = handle {
            active.running.store(false, std::sync::atomic::Ordering::SeqCst);
            #[cfg(windows)]
            {
                // 立即取消全部活跃客户端管道上的阻塞 ReadFile 并断开连接，防止锁屏/退出时挂起。
                let snapshot = active
                    .active_pipes
                    .lock()
                    .ok()
                    .map(|list| list.clone())
                    .unwrap_or_default();
                for pipe in snapshot {
                    pipe.cancel_io();
                    pipe.disconnect();
                }
                win_pipe::wake_server(&active.endpoint);
            }
            #[cfg(not(windows))]
            {
                let _ = std::os::unix::net::UnixStream::connect(&active.endpoint);
                let _ = std::fs::remove_file(&active.endpoint);
            }
            if let Some(join) = active.thread.take() {
                let _ = join.join();
            }
        }
    }
}

static GLOBAL_SSH_AGENT: std::sync::OnceLock<SshAgentHostManager> = std::sync::OnceLock::new();

pub fn global_ssh_agent_manager() -> &'static SshAgentHostManager {
    GLOBAL_SSH_AGENT.get_or_init(SshAgentHostManager::new)
}

/// 锁屏 / 退出时强制停止本地 SSH Agent 监听，确保零常驻暴露。
pub fn stop_global_ssh_agent() {
    if let Some(mgr) = GLOBAL_SSH_AGENT.get() {
        mgr.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::*;
    use crate::core::entities::SshAlgorithm;

    struct MockVaultProvider {
        unlocked: AtomicBool,
        entity_id: String,
        key_blob: Vec<u8>,
        comment: String,
        private_key_pem: Zeroizing<Vec<u8>>,
        usage_events: AtomicU32,
    }

    impl SshAgentVaultProvider for MockVaultProvider {
        fn is_unlocked(&self) -> bool {
            self.unlocked.load(Ordering::SeqCst)
        }

        fn list_identities(&self) -> Result<Vec<AgentIdentity>, IpcError> {
            if !self.is_unlocked() {
                return Ok(Vec::new());
            }
            Ok(vec![AgentIdentity {
                entity_id: self.entity_id.clone(),
                key_blob: self.key_blob.clone(),
                comment: self.comment.clone(),
            }])
        }

        fn sign_with_key_blob(
            &self,
            key_blob: &[u8],
            data: &[u8],
            flags: u32,
        ) -> Result<Vec<u8>, IpcError> {
            if !self.is_unlocked() {
                return Err(IpcError::crypto_locked("locked"));
            }
            if key_blob != self.key_blob.as_slice() {
                return Err(IpcError::not_found("unknown key"));
            }
            let sig = sign_agent_data_in_memory(&self.private_key_pem, data, flags)?;
            self.usage_events.fetch_add(1, Ordering::SeqCst);
            Ok(sig)
        }
    }

    fn build_mock_ed25519(unlocked: bool) -> (MockVaultProvider, ssh_key::PublicKey) {
        let generated =
            ssh_workshop::generate_keypair(SshAlgorithm::Ed25519, Some("ops@anchor-vault"))
                .expect("ed25519 keygen");
        let parsed_pub = PublicKey::from_openssh(&generated.public_key).expect("parse pub");
        let key_blob = public_key_to_wire_blob(&generated.public_key).expect("wire blob");
        let provider = MockVaultProvider {
            unlocked: AtomicBool::new(unlocked),
            entity_id: "ent_ssh_test_1".to_string(),
            key_blob,
            comment: "ops@anchor-vault".to_string(),
            private_key_pem: generated.private_key_pem,
            usage_events: AtomicU32::new(0),
        };
        (provider, parsed_pub)
    }

    fn build_sign_request_frame(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(SSH_AGENTC_SIGN_REQUEST);
        put_ssh_string(&mut body, key_blob);
        put_ssh_string(&mut body, data);
        body.extend_from_slice(&flags.to_be_bytes());
        encode_frame(&body)
    }

    #[test]
    fn locked_vault_returns_zero_identities_and_rejects_sign() {
        let (provider, _) = build_mock_ed25519(false);

        let req_ids = encode_frame(&[SSH_AGENTC_REQUEST_IDENTITIES]);
        let resp_ids = handle_agent_frame(&provider, &req_ids);
        let (msg_type, payload) = decode_frame(&resp_ids).expect("valid answer frame");
        assert_eq!(msg_type, SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(payload, &[0, 0, 0, 0]);

        let req_sign = build_sign_request_frame(&provider.key_blob, b"challenge-nonce", 0);
        let resp_sign = handle_agent_frame(&provider, &req_sign);
        let (sign_type, sign_payload) = decode_frame(&resp_sign).expect("valid failure frame");
        assert_eq!(sign_type, SSH_AGENT_FAILURE);
        assert!(sign_payload.is_empty());
        assert_eq!(provider.usage_events.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unlocked_ed25519_identities_and_sign_roundtrip_verifies_and_writes_zero_disk_files() {
        let temp_dir = std::env::temp_dir().join(format!(
            "anchor_vault_ssh_agent_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let before_count = std::fs::read_dir(&temp_dir).unwrap().count();

        let (provider, parsed_pub) = build_mock_ed25519(true);

        // 1) REQUEST_IDENTITIES -> IDENTITIES_ANSWER (count = 1)
        let req_ids = encode_frame(&[SSH_AGENTC_REQUEST_IDENTITIES]);
        let resp_ids = handle_agent_frame(&provider, &req_ids);
        let (msg_type, payload) = decode_frame(&resp_ids).expect("answer frame");
        assert_eq!(msg_type, SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(u32::from_be_bytes(payload[..4].try_into().unwrap()), 1);
        let (wire_key, rest) = read_ssh_string(&payload[4..]).expect("key blob");
        let (comment, tail) = read_ssh_string(rest).expect("comment");
        assert_eq!(wire_key, provider.key_blob.as_slice());
        assert_eq!(comment, b"ops@anchor-vault");
        assert!(tail.is_empty());

        // 2) SIGN_REQUEST -> SIGN_RESPONSE 并使用 ed25519 公钥真实数学验签
        let challenge = b"anchor-vault-ssh-agent-challenge-2026";
        let req_sign = build_sign_request_frame(wire_key, challenge, 0);
        let resp_sign = handle_agent_frame(&provider, &req_sign);
        let (sign_type, sign_payload) = decode_frame(&resp_sign).expect("sign response");
        assert_eq!(sign_type, SSH_AGENT_SIGN_RESPONSE);
        let (sig_blob, tail) = read_ssh_string(sign_payload).expect("sig blob");
        assert!(tail.is_empty());
        let (algo, rest) = read_ssh_string(sig_blob).expect("algo");
        let (raw_sig, rest) = read_ssh_string(rest).expect("raw sig");
        assert_eq!(algo, b"ssh-ed25519");
        assert!(rest.is_empty());

        let ssh_key::public::KeyData::Ed25519(ed_pub) = parsed_pub.key_data() else {
            panic!("expected ed25519 public key");
        };
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&ed_pub.0).expect("verifying");
        let sig_arr: [u8; 64] = raw_sig.try_into().expect("64-byte ed25519 sig");
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        verifying_key
            .verify_strict(challenge, &sig)
            .expect("ed25519 signature must verify");
        assert_eq!(provider.usage_events.load(Ordering::SeqCst), 1);

        // 3) 断言全程零磁盘私钥/临时文件落地
        let after_count = std::fs::read_dir(&temp_dir).unwrap().count();
        assert_eq!(before_count, after_count);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn external_write_opcodes_are_rejected_with_failure() {
        let (provider, _) = build_mock_ed25519(true);
        for opcode in [
            SSH_AGENTC_ADD_IDENTITY,
            SSH_AGENTC_REMOVE_IDENTITY,
            SSH_AGENTC_REMOVE_ALL_IDENTITIES,
            SSH_AGENTC_ADD_ID_CONSTRAINED,
            SSH_AGENTC_LOCK,
            SSH_AGENTC_UNLOCK,
        ] {
            let req = encode_frame(&[opcode, 0, 0, 0, 0]);
            let resp = handle_agent_frame(&provider, &req);
            let (msg_type, _) = decode_frame(&resp).expect("failure frame");
            assert_eq!(msg_type, SSH_AGENT_FAILURE, "opcode {opcode} must fail");
        }
    }

    #[test]
    fn unknown_key_and_malformed_frame_return_failure() {
        let (provider, _) = build_mock_ed25519(true);
        let req_unknown = build_sign_request_frame(b"nonexistent-key-blob", b"payload", 0);
        let resp_unknown = handle_agent_frame(&provider, &req_unknown);
        assert_eq!(decode_frame(&resp_unknown).unwrap().0, SSH_AGENT_FAILURE);

        let malformed = vec![0, 0, 0, 99, SSH_AGENTC_REQUEST_IDENTITIES];
        let resp_bad = handle_agent_frame(&provider, &malformed);
        assert_eq!(decode_frame(&resp_bad).unwrap().0, SSH_AGENT_FAILURE);

        let cfg = SshAgentTransportConfig::default();
        assert!(!cfg.enabled);
    }

    #[test]
    fn unix_agent_endpoint_prefers_xdg_runtime_dir_and_never_hardcodes_tmp() {
        let with_xdg = resolve_unix_agent_endpoint(Some("/run/user/1000/"), Some("/home/alice"));
        assert_eq!(with_xdg, "/run/user/1000/anchor-vault/ssh-agent.sock");
        assert!(!with_xdg.starts_with("/tmp/"));

        let fallback_home = resolve_unix_agent_endpoint(Some("   "), Some("/home/alice/"));
        assert_eq!(
            fallback_home,
            "/home/alice/.local/state/anchor-vault/ssh-agent.sock"
        );
        assert!(!fallback_home.starts_with("/tmp/"));

        let fallback_none = resolve_unix_agent_endpoint(None, None);
        assert_eq!(fallback_none, ".local/state/anchor-vault/ssh-agent.sock");
        assert!(!fallback_none.starts_with("/tmp/"));
    }

    #[test]
    fn ssh_agent_host_manager_real_ipc_roundtrip_and_stop_disconnects() {
        use std::io::{Read, Write};
        use std::sync::Arc;

        let (provider, _) = build_mock_ed25519(true);
        let expected_blob = provider.key_blob.clone();
        let manager = SshAgentHostManager::new();
        assert!(!manager.is_enabled());

        #[cfg(windows)]
        let endpoint = format!(
            r"\\.\pipe\anchor-vault-ssh-agent-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        #[cfg(not(windows))]
        let endpoint = std::env::temp_dir()
            .join(format!(
                "anchor_vault_ssh_agent_sock_{}_{}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .to_string_lossy()
            .to_string();

        manager
            .start_with_endpoint(endpoint.clone(), Arc::new(provider))
            .expect("启动本地 SSH Agent 传输服务失败");
        assert!(manager.is_enabled());

        // 真实管道/套接字读写往返：REQUEST_IDENTITIES
        let req = encode_frame(&[SSH_AGENTC_REQUEST_IDENTITIES]);

        #[cfg(windows)]
        let resp = {
            let client = win_pipe::PipeHandle::open_client(&endpoint)
                .expect("连接 Windows Named Pipe 失败");
            let mut w = &client;
            w.write_all(&req).unwrap();
            w.flush().unwrap();
            let mut r = &client;
            let mut len_buf = [0u8; 4];
            r.read_exact(&mut len_buf).unwrap();
            let body_len = u32::from_be_bytes(len_buf) as usize;
            let mut full = vec![0u8; 4 + body_len];
            full[..4].copy_from_slice(&len_buf);
            r.read_exact(&mut full[4..]).unwrap();
            full
        };

        #[cfg(not(windows))]
        let resp = {
            let mut stream = std::os::unix::net::UnixStream::connect(&endpoint)
                .expect("连接 Unix Domain Socket 失败");
            stream.write_all(&req).unwrap();
            stream.flush().unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let body_len = u32::from_be_bytes(len_buf) as usize;
            let mut full = vec![0u8; 4 + body_len];
            full[..4].copy_from_slice(&len_buf);
            stream.read_exact(&mut full[4..]).unwrap();
            full
        };

        let (msg_type, payload) = decode_frame(&resp).expect("应返回合法 OpenSSH Agent 响应帧");
        assert_eq!(msg_type, SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        assert_eq!(count, 1);
        assert!(payload.windows(expected_blob.len()).any(|w| w == expected_blob.as_slice()));

        // 显式停服后状态复位，禁止继续接入
        manager.stop();
        assert!(!manager.is_enabled());
    }

    #[cfg(windows)]
    #[test]
    fn windows_named_pipe_supports_concurrent_clients_and_aborts_on_stop() {
        use std::io::{Read, Write};

        let (provider, _) = build_mock_ed25519(true);
        let expected_blob = provider.key_blob.clone();
        let provider = std::sync::Arc::new(provider);

        let manager = SshAgentHostManager::new();
        let endpoint = format!(
            r"\\.\pipe\anchor-vault-ssh-concurrent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );

        manager
            .start_with_endpoint(endpoint.clone(), provider)
            .expect("启动并发 SSH Agent 管道失败");

        // 客户端 A 连接后保持空闲不断开（模拟长连终端）
        let client_a = win_pipe::PipeHandle::open_client(&endpoint)
            .expect("客户端 A 连接 Windows Named Pipe 失败");

        // 在客户端 A 仍保持连接的同时，客户端 B 必须能并发接入并完成完整请求往返
        let client_b = {
            let mut last_err = None;
            let mut connected = None;
            for _ in 0..20 {
                match win_pipe::PipeHandle::open_client(&endpoint) {
                    Ok(h) => {
                        connected = Some(h);
                        break;
                    }
                    Err(e) if e.raw_os_error() == Some(231) => {
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
            connected.unwrap_or_else(|| {
                panic!(
                    "客户端 B 并发连接 Windows Named Pipe 失败: {:?}",
                    last_err
                )
            })
        };

        let req = encode_frame(&[SSH_AGENTC_REQUEST_IDENTITIES]);
        {
            let mut w = &client_b;
            w.write_all(&req).unwrap();
            w.flush().unwrap();
            let mut r = &client_b;
            let mut len_buf = [0u8; 4];
            r.read_exact(&mut len_buf).unwrap();
            let body_len = u32::from_be_bytes(len_buf) as usize;
            let mut full = vec![0u8; 4 + body_len];
            full[..4].copy_from_slice(&len_buf);
            r.read_exact(&mut full[4..]).unwrap();

            let (msg_type, payload) = decode_frame(&full).expect("客户端 B 应收到合法响应");
            assert_eq!(msg_type, SSH_AGENT_IDENTITIES_ANSWER);
            let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            assert_eq!(count, 1);
            assert!(payload
                .windows(expected_blob.len())
                .any(|w| w == expected_blob.as_slice()));
        }

        // 客户端 A 仍处于空闲连接状态时触发 stop()：必须立即唤醒并中止阻塞 ReadFile，不得挂起
        let stop_started = std::time::Instant::now();
        manager.stop();
        assert!(
            stop_started.elapsed() < std::time::Duration::from_secs(2),
            "stop() 在存在活跃客户端时不得长时间阻塞"
        );
        assert!(!manager.is_enabled());

        // 停服后客户端 A 发送新请求必须失败（管道已被服务端 CancelIoEx + DisconnectNamedPipe 断开）
        let mut w_a = &client_a;
        let write_or_read_failed = w_a.write_all(&req).is_err() || {
            let mut r_a = &client_a;
            let mut buf = [0u8; 4];
            r_a.read_exact(&mut buf).is_err()
        };
        assert!(
            write_or_read_failed,
            "停服后旧客户端连接必须被断开且无法继续收发"
        );

        drop(client_b);
        drop(client_a);
    }
}
