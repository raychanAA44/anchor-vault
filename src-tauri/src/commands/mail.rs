//! 邮箱中枢域命令：通道 CRUD / 同步 / OAuth2 / 远图 / EML / FTS / OTP。

use super::*;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mail_messages(
    state: State<'_, VaultRuntime>,
    query: MailMessageQuery,
) -> Result<Page<MailMessage>, IpcError> {
    state.with_session(|session| repo::list_mail_messages(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_appeal_logs(
    state: State<'_, VaultRuntime>,
    query: AppealLogQuery,
) -> Result<Page<AppealLog>, IpcError> {
    state.with_session(|session| repo::list_appeal_logs(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_mail_hub_snapshot(
    state: State<'_, VaultRuntime>,
) -> Result<MailHubSnapshot, IpcError> {
    state.with_session(|session| repo::mail_hub_snapshot(&session.db).map_err(Into::into))
}

// ---------------------------------------------------------------------------
// Phase 2A：邮箱中枢 13 条命令（通道 / 同步 / 阅读 / OTP / 发现）
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mail_channels(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<MailChannelView>, IpcError> {
    state.with_session(|session| repo::list_mail_channels(&session.db).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_mail_channel(
    state: State<'_, VaultRuntime>,
    request: UpsertMailChannelRequest,
) -> Result<MailChannelView, IpcError> {
    state.with_session(|session| {
        let mut request = request;
        let mut patch = None;
        if !matches!(request.protocol, MailChannelProtocol::EmlImport)
            && (request.secret_plaintext.is_some() || request.oauth_client_secret.is_some())
        {
            let channel_id = match request.id.clone() {
                Some(id) => id,
                None => {
                    let id = new_mail_channel_id()?;
                    request.id = Some(id.clone());
                    id
                }
            };
            let mut bundle = match request.secret_plaintext.take() {
                Some(secret) => bundle_from_request_secret(request.protocol, &secret),
                None => MailCredentialBundle::default(),
            };
            if let Some(client_secret) = request.oauth_client_secret.take() {
                if client_secret.trim().is_empty() {
                    return Err(IpcError::validation_failed(
                        "oauth_client_secret 不得为空白",
                    ));
                }
                bundle.client_secret = Some(client_secret);
            }
            let reference = seal_mail_bundle(session, &channel_id, request.protocol, &bundle)?;
            let oauth_protocol = matches!(
                request.protocol,
                MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
            );
            let has_tokens = bundle.access_token.is_some() || bundle.refresh_token.is_some();
            patch = Some(repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: oauth_protocol.then_some(!has_tokens),
            });
        }
        match patch {
            Some(patch) => repo::upsert_mail_channel_with_credential(
                &session.db,
                &session.cold,
                &request,
                patch,
            )
            .map_err(Into::into),
            None => {
                repo::upsert_mail_channel(&session.db, &session.cold, &request).map_err(Into::into)
            }
        }
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_mail_channel(
    state: State<'_, VaultRuntime>,
    request: DeleteMailChannelRequest,
) -> Result<DeleteMailChannelResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::delete_mail_channel(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![MutationDomain::Mail],
            Vec::new(),
            None,
        )?);
        Ok(response)
    })
}

pub(crate) const MAIL_CREDENTIAL_PURPOSE: &str = "mail_credential_bundle";

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct MailCredentialBundle {
    #[serde(default)]
    pub(crate) access_token: Option<String>,
    #[serde(default)]
    pub(crate) refresh_token: Option<String>,
    #[serde(default)]
    pub(crate) client_secret: Option<String>,
    #[serde(default)]
    pub(crate) token_type: Option<String>,
    #[serde(default)]
    pub(crate) expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) scope: Option<String>,
    #[serde(default)]
    pub(crate) password: Option<String>,
    #[serde(default)]
    pub(crate) bearer_token: Option<String>,
}

impl std::fmt::Debug for MailCredentialBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailCredentialBundle")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for MailCredentialBundle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(value) = self.access_token.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.refresh_token.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.client_secret.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.password.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.bearer_token.as_mut() {
            value.zeroize();
        }
    }
}

impl zeroize::ZeroizeOnDrop for MailCredentialBundle {}

fn mail_protocol_key(protocol: MailChannelProtocol) -> Result<String, IpcError> {
    serde_json::to_value(protocol)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .ok_or_else(|| IpcError::storage("邮箱协议序列化失败"))
}

fn new_mail_channel_id() -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("mch_{}", crypto::hex_encode(&bytes)))
}

fn read_mail_bundle(
    session: &VaultSession,
    record: &MailChannelRecord,
) -> Result<Option<MailCredentialBundle>, IpcError> {
    let Some(reference) = record.credential_ref.as_ref() else {
        return Ok(None);
    };
    let sealed = session
        .cold
        .get(&reference.cold_blob_id)
        .map_err(IpcError::storage)?;
    let protocol = mail_protocol_key(record.protocol)?;
    let plaintext = crypto::open_mail_credential_by_format(
        &session.mail_key,
        record.cred_format_version,
        &record.id,
        &protocol,
        MAIL_CREDENTIAL_PURPOSE,
        &sealed,
    )
    .map_err(|_| IpcError::storage("邮箱凭据解封失败（AAD 或密钥不匹配）"))?;
    if record.cred_format_version == crypto::MAIL_CRED_FORMAT_V0_LEGACY {
        let text = String::from_utf8(plaintext.to_vec())
            .map_err(|_| IpcError::storage("邮箱凭据不是 UTF-8"))?;
        if let Ok(bundle) = serde_json::from_str::<MailCredentialBundle>(&text) {
            return Ok(Some(bundle));
        }
        let mut bundle = MailCredentialBundle::default();
        match record.protocol {
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
                bundle.refresh_token = Some(text)
            }
            MailChannelProtocol::CloudflareWorker => bundle.bearer_token = Some(text),
            _ => bundle.password = Some(text),
        }
        return Ok(Some(bundle));
    }
    let bundle = serde_json::from_slice::<MailCredentialBundle>(&plaintext)
        .map_err(|_| IpcError::storage("邮箱凭据 bundle 损坏"))?;
    Ok(Some(bundle))
}

fn seal_mail_bundle(
    session: &VaultSession,
    channel_id: &str,
    protocol: MailChannelProtocol,
    bundle: &MailCredentialBundle,
) -> Result<SecretRef, IpcError> {
    let json = serde_json::to_vec(bundle)
        .map_err(|err| IpcError::storage(format!("凭据 bundle 序列化失败: {err}")))?;
    let protocol_key = mail_protocol_key(protocol)?;
    let sealed = crypto::seal_mail_credential_v1(
        &session.mail_key,
        channel_id,
        &protocol_key,
        MAIL_CREDENTIAL_PURPOSE,
        &json,
    )
    .map_err(|_| IpcError::storage("邮箱凭据封装失败"))?;
    let blob = session
        .cold
        .put(&sealed, Some("application/octet-stream"))
        .map_err(IpcError::storage)?;
    Ok(SecretRef {
        kind: crate::core::entities::SecretKind::Password,
        cold_blob_id: blob.blob_id,
        hint: Some("邮箱凭据（v1 AEAD）".to_string()),
    })
}

fn bundle_from_request_secret(protocol: MailChannelProtocol, secret: &str) -> MailCredentialBundle {
    let mut bundle = MailCredentialBundle::default();
    match protocol {
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
            bundle.refresh_token = Some(secret.to_string())
        }
        MailChannelProtocol::CloudflareWorker => bundle.bearer_token = Some(secret.to_string()),
        _ => bundle.password = Some(secret.to_string()),
    }
    bundle
}

fn sync_channel_frame(
    state: &VaultRuntime,
    channel_id: &str,
    max_messages: u32,
) -> Result<(bridge::SyncChannelFrame, u64, String), IpcError> {
    state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, channel_id)?;
        let record = view.channel.clone();
        if matches!(record.protocol, MailChannelProtocol::EmlImport) {
            return Err(IpcError::invalid_argument(
                "eml_import 通道不需要网络同步，请使用 vault_import_eml",
            ));
        }
        if matches!(record.protocol, MailChannelProtocol::CloudflareWorker) {
            return Err(IpcError::invalid_argument(
                "cloudflare_worker 必须走 Worker 同步路径",
            ));
        }
        if record.reauth_required {
            return Err(IpcError::conflict("该邮箱通道需要重新授权"));
        }
        let host = record
            .host
            .clone()
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 host"))?;
        let port = record
            .port
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 port"))?;
        // Proton Bridge 仅连本地 127.0.0.1 回环，不出宿主机公网，豁免外部代理硬阻断；
        // 其余全部联网协议在跨隔离组（cross_group_isolation = 1）下强制要求独立代理。
        if !matches!(record.protocol, MailChannelProtocol::ProtonBridge) {
            ensure_proxy_for_isolated_group(
                session.db.conn(),
                &record.mailbox_entity_id,
                record.proxy_node_id.as_deref(),
            )?;
        }
        let proxy = match record.proxy_node_id.as_deref() {
            Some(proxy_id) => {
                repo::validate_mail_proxy(&session.db, proxy_id, false)?;
                let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
                Some(bridge::ProxyEndpointFrame {
                    host: proxy.host,
                    port: proxy.port,
                    username: proxy.username.map(|value| value.to_string()),
                    password: proxy.password.map(|value| value.to_string()),
                })
            }
            None => None,
        };
        let username = record
            .username
            .clone()
            .unwrap_or_else(|| view.mailbox_address.clone());
        let bundle = read_mail_bundle(session, &record)?;
        let (password, access_token, auth_mode) = match record.protocol {
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
                let access_token = bundle
                    .as_ref()
                    .and_then(|bundle| bundle.access_token.clone())
                    .ok_or_else(|| IpcError::conflict("OAuth 通道缺少 access_token，请重新授权"))?;
                (None, Some(access_token), bridge::MailAuthMode::Xoauth2)
            }
            _ => {
                let password = bundle
                    .as_ref()
                    .and_then(|bundle| bundle.password.clone())
                    .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少凭据"))?;
                (Some(password), None, bridge::MailAuthMode::Password)
            }
        };
        let frame = bridge::SyncChannelFrame {
            channel_id: record.id.clone(),
            host,
            port,
            tls_mode: match record.tls_mode {
                MailChannelTlsMode::ImplicitTls => bridge::BridgeTlsMode::ImplicitTls,
                MailChannelTlsMode::Starttls => bridge::BridgeTlsMode::Starttls,
                MailChannelTlsMode::None => bridge::BridgeTlsMode::None,
            },
            username,
            password,
            access_token,
            auth_mode,
            proxy,
            folder: record.folder.clone(),
            uidvalidity: record
                .uidvalidity
                .map(|value| value.min(u32::MAX as u64) as u32),
            last_uid: record.last_uid.min(u32::MAX as u64) as u32,
            max_messages: max_messages.clamp(1, 200),
            is_proton_bridge: matches!(record.protocol, MailChannelProtocol::ProtonBridge),
            timeout_ms: 120_000,
        };
        Ok((frame, record.channel_version, view.mailbox_address))
    })
}

fn worker_channel_frame(
    state: &VaultRuntime,
    channel_id: &str,
    max_messages: u32,
) -> Result<(bridge::WorkerSyncFrame, u64, String, String), IpcError> {
    state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, channel_id)?;
        let record = view.channel.clone();
        if !matches!(record.protocol, MailChannelProtocol::CloudflareWorker) {
            return Err(IpcError::invalid_argument("通道不是 cloudflare_worker"));
        }
        ensure_proxy_for_isolated_group(
            session.db.conn(),
            &record.mailbox_entity_id,
            record.proxy_node_id.as_deref(),
        )?;
        let proxy_id = record
            .proxy_node_id
            .as_deref()
            .ok_or_else(|| IpcError::validation_failed("cloudflare_worker 通道缺少代理绑定"))?;
        repo::validate_mail_proxy(&session.db, proxy_id, true)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let endpoint = record
            .worker_endpoint_url
            .clone()
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 endpoint"))?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 Bearer 凭据"))?;
        let bearer_token = bundle
            .bearer_token
            .clone()
            .or_else(|| bundle.access_token.clone())
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 Bearer 凭据"))?;
        let frame = bridge::WorkerSyncFrame {
            channel_id: record.id.clone(),
            endpoint_url: endpoint,
            bearer_token: Zeroizing::new(bearer_token),
            proxy: bridge::ProxyEndpointFrame {
                host: proxy.host,
                port: proxy.port,
                username: proxy.username.map(|value| value.to_string()),
                password: proxy.password.map(|value| value.to_string()),
            },
            last_uid: record.last_uid.min(u32::MAX as u64) as u32,
            max_messages: max_messages.clamp(1, 200),
            timeout_ms: 120_000,
        };
        Ok((
            frame,
            record.channel_version,
            view.mailbox_address,
            record.folder.clone(),
        ))
    })
}

fn run_bridge_flow<T>(
    state: &VaultRuntime,
    epoch: u64,
    flow: impl FnOnce(&mut bridge::BridgeIo) -> Result<T, IpcError>,
) -> Result<T, IpcError> {
    let (handle, mut io) = bridge::spawn_supervised(|handle| state.register_bridge(epoch, handle))?;
    let result = flow(&mut io);
    match &result {
        Ok(_) => handle.mark_finished(),
        Err(_) => handle.terminate_and_wait(),
    }
    state.unregister_bridge(handle.id());
    result
}

/// Async variant used by the exact `(state, request)` Tauri commands: the
/// sidecar is registered briefly, then all blocking pipe I/O runs in
/// `spawn_blocking` without holding the SQLCipher session lock.
async fn run_sidecar_rpc<T: Send + 'static>(
    state: &VaultRuntime,
    epoch: u64,
    flow: impl FnOnce(&mut bridge::BridgeIo) -> Result<T, IpcError> + Send + 'static,
) -> Result<T, IpcError> {
    let (handle, io) = bridge::spawn_supervised(|handle| state.register_bridge(epoch, handle))?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut io = io;
        flow(&mut io)
    })
    .await
    .map_err(join_error)?;
    match &result {
        Ok(_) => handle.mark_finished(),
        Err(_) => handle.terminate_and_wait(),
    }
    state.unregister_bridge(handle.id());
    result
}

fn oauth_access_token_state(
    session: &VaultSession,
    record: &MailChannelRecord,
) -> Result<(bool, bool), IpcError> {
    let bundle = read_mail_bundle(session, record)?;
    let has_access = bundle
        .as_ref()
        .and_then(|bundle| bundle.access_token.as_deref())
        .map(|token| !token.is_empty())
        .unwrap_or(false);
    let has_refresh = bundle
        .as_ref()
        .and_then(|bundle| bundle.refresh_token.as_deref())
        .map(|token| !token.is_empty())
        .unwrap_or(false);
    let now = crate::mail::parser::now_millis();
    let needs_refresh = match bundle.as_ref().and_then(|bundle| bundle.expires_at) {
        Some(expires_at) => expires_at <= now.saturating_add(60_000),
        None => !has_access,
    };
    Ok((needs_refresh, has_refresh))
}

fn ensure_oauth_access_token(
    app: &tauri::AppHandle,
    state: &VaultRuntime,
    channel_id: &str,
) -> Result<(), IpcError> {
    let (needs_refresh, has_refresh) = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        oauth_access_token_state(session, &record)
    })?;
    if !needs_refresh {
        return Ok(());
    }
    if !has_refresh {
        state.with_session(|session| {
            repo::mark_mail_channel_reauth_required(&session.db, channel_id).map_err(Into::into)
        })?;
        return Err(IpcError::conflict("OAuth refresh_token 缺失，请重新授权"));
    }
    let _ = app;
    oauth_refresh_blocking(app, channel_id)?;
    Ok(())
}

fn sync_mail_channel_blocking(
    app: &tauri::AppHandle,
    request: SyncMailChannelRequest,
) -> Result<SyncMailChannelResponse, IpcError> {
    let state = app.state::<VaultRuntime>();
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let max_messages = request.max_messages.unwrap_or(50).clamp(1, 200);
    let (protocol, mailbox_entity_id) = state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, &request.channel_id)?;
        Ok((view.channel.protocol, view.channel.mailbox_entity_id))
    })?;
    if matches!(protocol, MailChannelProtocol::EmlImport) {
        return Err(IpcError::invalid_argument(
            "eml_import 通道不需要网络同步，请使用 vault_import_eml",
        ));
    }

    let (fetched, folder, expected_version, mailbox_address) =
        if matches!(protocol, MailChannelProtocol::CloudflareWorker) {
            let (frame, expected_version, mailbox_address, folder) =
                worker_channel_frame(&state, &request.channel_id, max_messages)?;
            let fetched = run_bridge_flow(&state, epoch, |io| {
                io.handshake()?;
                let outcome = io.worker_sync(frame)?;
                io.shutdown()?;
                Ok(outcome)
            })?;
            (fetched, folder, expected_version, mailbox_address)
        } else {
            if matches!(
                protocol,
                MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
            ) {
                ensure_oauth_access_token(app, &state, &request.channel_id)?;
            }
            let (frame, expected_version, mailbox_address) =
                sync_channel_frame(&state, &request.channel_id, max_messages)?;
            let folder = frame.folder.clone();
            let fetched = run_bridge_flow(&state, epoch, |io| {
                io.handshake()?;
                let outcome = io.sync(frame)?;
                io.shutdown()?;
                Ok(outcome)
            })?;
            (fetched, folder, expected_version, mailbox_address)
        };

    let pairs: Vec<(u32, Vec<u8>)> = fetched
        .messages
        .into_iter()
        .map(|mut message| (message.uid, std::mem::take(&mut message.raw_eml)))
        .collect();
    let run = state.with_session(|session| {
        state.ensure_session_epoch(epoch)?;
        let outcome = ingest::sync_ingest(
            &session.db,
            &session.cold,
            &request.channel_id,
            expected_version,
            &mailbox_entity_id,
            &mailbox_address,
            &folder,
            fetched.uidvalidity,
            fetched.uidvalidity_reset,
            &pairs,
            now,
        )?;
        if let Some(pending) = outcome.pending_otp.as_ref() {
            let current = repo::get_mail_channel(&session.db, &request.channel_id)?;
            if current.channel.channel_version <= expected_version {
                return Err(IpcError::conflict("邮件通道版本失效，已拒绝推送 OTP 事件"));
            }
            app.emit("vault://mail-otp", pending.banner(epoch))
                .map_err(join_error)?;
        }
        Ok(SyncMailChannelResponse {
            channel_id: request.channel_id.clone(),
            channel_version: outcome.channel_version,
            fetched_count: outcome.fetched_count,
            inserted_count: outcome.inserted_count,
            uidvalidity_reset: outcome.uidvalidity_reset,
            sync_status: crate::core::entities::MailChannelSyncStatus::Ok,
            last_sync_at: outcome.last_sync_at,
            last_error: None,
            receipt: Some(build_mutation_receipt(
                session,
                vec![MutationDomain::Mail],
                Vec::new(),
                None,
            )?),
        })
    });
    if let Err(err) = &run {
        let _ = state.with_session(|session| {
            state.ensure_session_epoch(epoch)?;
            ingest::mark_channel_error(
                &session.db,
                &request.channel_id,
                expected_version,
                &err.message,
                crate::mail::parser::now_millis(),
            )
        });
    }
    run
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_sync_mail_channel(
    app: tauri::AppHandle,
    request: SyncMailChannelRequest,
) -> Result<SyncMailChannelResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || sync_mail_channel_blocking(&app, request))
        .await
        .map_err(join_error)?
}

// ---------------------------------------------------------------------------
// Phase 2B Batch 1：OAuth2 / Cloudflare Worker / 远程图片（单次、零落盘）
// ---------------------------------------------------------------------------

const GMAIL_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const OUTLOOK_TOKEN_ENDPOINT: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const DEFAULT_OAUTH_REDIRECT: &str = "http://127.0.0.1:53682/callback";

#[derive(Clone, Debug)]
struct LoopbackCallback {
    epoch: u64,
    callback_url: Option<String>,
    error: Option<String>,
    created_at: i64,
}

fn oauth_loopback_store() -> &'static Mutex<HashMap<String, LoopbackCallback>> {
    static STORE: OnceLock<Mutex<HashMap<String, LoopbackCallback>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (
                (bytes[index + 1] as char).to_digit(16),
                (bytes[index + 2] as char).to_digit(16),
            ) {
                out.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(value: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in value.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(key), percent_decode(value));
    }
    params
}

fn base64url(bytes: &[u8]) -> String {
    bridge::base64_encode(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", byte));
        }
    }
    out
}

pub(crate) fn oauth_authorize_url(
    provider: MailChannelProtocol,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> String {
    let (base, scope, extra) = match provider {
        MailChannelProtocol::GmailOauth2 => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://mail.google.com/",
            "access_type=offline&prompt=consent",
        ),
        _ => (
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "offline_access https://outlook.office.com/IMAP.AccessAsUser.All",
            "response_mode=query",
        ),
    };
    format!(
        "{base}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&code_challenge={}&code_challenge_method=S256&{extra}",
        url_encode(client_id),
        url_encode(redirect_uri),
        url_encode(scope),
        url_encode(state),
        url_encode(challenge),
    )
}

pub(crate) fn parse_oauth_callback(
    callback_url: &str,
    registered_redirect_uri: &str,
    expected_state: &str,
) -> Result<String, IpcError> {
    if callback_url.len() > 8192 || callback_url.contains('#') {
        return Err(IpcError::invalid_argument("callback_url 非法"));
    }
    if callback_url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(IpcError::invalid_argument("callback_url 含非法字符"));
    }
    let (base, query) = callback_url
        .split_once('?')
        .ok_or_else(|| IpcError::invalid_argument("callback_url 必须包含查询参数"))?;
    if base != registered_redirect_uri {
        return Err(IpcError::invalid_argument(
            "callback_url 与已登记的 redirect_uri 不匹配",
        ));
    }
    let params = query_params(query);
    if params.get("state").map(String::as_str) != Some(expected_state) {
        return Err(IpcError::invalid_argument("OAuth state 不匹配或缺失"));
    }
    if let Some(error) = params.get("error") {
        let safe: String = error
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
            .take(64)
            .collect();
        return Err(IpcError::conflict(format!("OAuth 授权被拒绝: {safe}")));
    }
    params
        .get("code")
        .filter(|code| !code.is_empty())
        .cloned()
        .ok_or_else(|| IpcError::invalid_argument("callback_url 缺少 code"))
}

fn oauth_token_endpoint(provider: MailChannelProtocol) -> Result<&'static str, IpcError> {
    match provider {
        MailChannelProtocol::GmailOauth2 => Ok(GMAIL_TOKEN_ENDPOINT),
        MailChannelProtocol::OutlookOauth2 => Ok(OUTLOOK_TOKEN_ENDPOINT),
        _ => Err(IpcError::invalid_argument("协议不是 OAuth2 邮箱通道")),
    }
}

fn run_oauth_token(
    state: &VaultRuntime,
    epoch: u64,
    frame: bridge::OAuthTokenFrame,
) -> Result<bridge::OAuthTokenOutcome, IpcError> {
    run_bridge_flow(state, epoch, |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
}

fn spawn_loopback_listener(
    state_name: String,
    epoch: u64,
    expected_state: String,
    listener: TcpListener,
    port: u16,
    created_at: i64,
) {
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        let _ = listener.set_nonblocking(true);
        loop {
            if std::time::Instant::now() >= deadline {
                return;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buffer = [0u8; 8192];
                    let read = match stream.read(&mut buffer) {
                        Ok(read) => read,
                        Err(_) => continue,
                    };
                    let request = String::from_utf8_lossy(&buffer[..read]);
                    let target = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if !target.starts_with('/') {
                        continue;
                    }
                    let callback_url = format!("http://127.0.0.1:{port}{target}");
                    let params = target
                        .split_once('?')
                        .map(|(_, query)| query_params(query))
                        .unwrap_or_default();
                    let valid_state =
                        params.get("state").map(String::as_str) == Some(expected_state.as_str());
                    if valid_state {
                        if let Ok(mut store) = oauth_loopback_store().lock() {
                            store.insert(
                                state_name.clone(),
                                LoopbackCallback {
                                    epoch,
                                    callback_url: Some(callback_url),
                                    error: None,
                                    created_at,
                                },
                            );
                        }
                    }
                    let body = "<!doctype html><meta charset=\"utf-8\"><title>Anchor Vault</title><p>Authorization received. You can close this window.</p>";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    return;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => return,
            }
        }
    });
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mail_oauth_start(
    state: State<'_, VaultRuntime>,
    request: MailOAuthStartRequest,
) -> Result<MailOAuthStartResponse, IpcError> {
    if !matches!(
        request.protocol,
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
    ) {
        return Err(IpcError::invalid_argument(
            "OAuth 仅支持 gmail_oauth2 / outlook_oauth2",
        ));
    }
    if request.client_id.trim().is_empty() {
        return Err(IpcError::invalid_argument("client_id 不得为空"));
    }
    let epoch = state.session_epoch();
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，请先解锁"));
    }
    let now = crate::mail::parser::now_millis();
    let (mailbox_entity_id, proxy_node_id, client_id, redirect_uri) =
        state.with_session(|session| {
            let mut mailbox_entity_id = request.mailbox_entity_id.clone();
            let mut proxy_node_id = request.proxy_node_id.clone();
            let mut client_id = request.client_id.clone();
            let mut redirect_uri = request.redirect_uri.clone();
            if let Some(channel_id) = request.channel_id.as_deref() {
                let view = repo::get_mail_channel(&session.db, channel_id)?;
                let record = view.channel;
                if record.protocol != request.protocol {
                    return Err(IpcError::invalid_argument("通道协议与请求不一致"));
                }
                if record.mailbox_entity_id != request.mailbox_entity_id {
                    return Err(IpcError::invalid_argument("通道邮箱与请求不一致"));
                }
                mailbox_entity_id = record.mailbox_entity_id.clone();
                match record.proxy_node_id.as_deref() {
                    Some(bound) => {
                        if let Some(requested) = proxy_node_id.as_deref() {
                            if requested != bound {
                                return Err(IpcError::invalid_argument(
                                    "proxy_node_id 与已绑定通道代理不一致",
                                ));
                            }
                        }
                        proxy_node_id = Some(bound.to_string());
                    }
                    None => {}
                }
                if let Some(stored_client) = record.oauth_client_id.as_deref() {
                    if client_id.trim().is_empty() {
                        client_id = stored_client.to_string();
                    }
                }
                if redirect_uri.is_none() {
                    redirect_uri = record.oauth_redirect_uri.clone();
                }
            }
            ensure_proxy_for_isolated_group(
                session.db.conn(),
                &mailbox_entity_id,
                proxy_node_id.as_deref(),
            )?;
            let proxy_id = proxy_node_id.as_deref().ok_or_else(|| {
                IpcError::validation_failed("OAuth2 通道必须绑定 SOCKS5 代理节点")
            })?;
            repo::validate_mail_proxy(&session.db, proxy_id, false)?;
            Ok((
                mailbox_entity_id,
                proxy_id.to_string(),
                client_id,
                redirect_uri,
            ))
        })?;

    let mut listener_port = None;
    let listener = if request.use_loopback_listener {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|err| IpcError::storage(format!("绑定 OAuth 回环监听失败: {err}")))?;
        listener_port = Some(
            listener
                .local_addr()
                .map_err(|err| IpcError::storage(format!("读取回环端口失败: {err}")))?
                .port(),
        );
        Some(listener)
    } else {
        None
    };
    let redirect_uri = match listener_port {
        Some(port) => format!("http://127.0.0.1:{port}/callback"),
        None => redirect_uri.unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
    };
    repo::validate_mail_oauth_redirect_uri(&redirect_uri)?;

    let state_bytes = crypto::random_bytes::<32>()
        .map_err(|err| IpcError::storage(format!("生成 OAuth state 失败: {err}")))?;
    let verifier_bytes = crypto::random_bytes::<32>()
        .map_err(|err| IpcError::storage(format!("生成 PKCE verifier 失败: {err}")))?;
    let oauth_state = crypto::hex_encode(&state_bytes);
    let verifier = base64url(&verifier_bytes);
    let challenge = base64url(&crypto::sha256(verifier.as_bytes()));
    let authorize_url = oauth_authorize_url(
        request.protocol,
        &client_id,
        &redirect_uri,
        &oauth_state,
        &challenge,
    );
    let entry = OAuthPendingEntry {
        redirect_uri: redirect_uri.clone(),
        pkce_verifier: Zeroizing::new(verifier),
        provider: request.protocol,
        channel_id: request.channel_id.clone(),
        mailbox_entity_id,
        client_id,
        client_secret: request.client_secret.clone().map(Zeroizing::new),
        proxy_node_id: Some(proxy_node_id),
        folder: request.folder.clone(),
        cache_days: request.cache_days,
        session_epoch: epoch,
        created_at: now,
        callback_url: None,
        loopback_error: None,
    };
    state.insert_oauth_pending(oauth_state.clone(), entry)?;
    if let Some(listener) = listener {
        spawn_loopback_listener(
            oauth_state.clone(),
            epoch,
            oauth_state.clone(),
            listener,
            listener_port.unwrap_or(0),
            now,
        );
    }
    Ok(MailOAuthStartResponse {
        session_epoch: epoch,
        state: oauth_state,
        authorize_url,
        redirect_uri,
        expires_at: now.saturating_add(crate::runtime::OAUTH_PENDING_TTL_MS),
        loopback_listening: listener_port.is_some(),
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mail_oauth_loopback_status(
    state: State<'_, VaultRuntime>,
    request: MailOAuthLoopbackStatusRequest,
) -> Result<MailOAuthLoopbackStatusResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    if let Ok(mut store) = oauth_loopback_store().lock() {
        if let Some(entry) = store.remove(&request.state) {
            if now.saturating_sub(entry.created_at) <= crate::runtime::OAUTH_PENDING_TTL_MS {
                state.attach_oauth_loopback_callback(
                    &request.state,
                    entry.epoch,
                    entry.callback_url.clone(),
                    entry.error.clone(),
                    now,
                )?;
            }
        }
    }
    let (received, callback_url, error) = state.peek_oauth_loopback_status(&request.state, now)?;
    Ok(MailOAuthLoopbackStatusResponse {
        state: request.state,
        received,
        callback_url: callback_url.map(|value| value.to_string()),
        error,
    })
}

async fn oauth_complete_with_state(
    state: &VaultRuntime,
    epoch: u64,
    request: MailOAuthCompleteRequest,
    entry: OAuthPendingEntry,
    code: String,
) -> Result<MailOAuthCompleteResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    let proxy_id = entry
        .proxy_node_id
        .as_deref()
        .ok_or_else(|| IpcError::validation_failed("OAuth 挂起态缺少代理绑定"))?;
    let proxy = state.with_session(|session| {
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        ingest::proxy_config(&session.db, &session.cold, proxy_id)
    })?;
    let proxy_frame = bridge::ProxyEndpointFrame {
        host: proxy.host,
        port: proxy.port,
        username: proxy.username.map(|value| value.to_string()),
        password: proxy.password.map(|value| value.to_string()),
    };
    let client_secret = request
        .client_secret
        .clone()
        .map(Zeroizing::new)
        .or_else(|| entry.client_secret.clone());
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(entry.provider)?,
        token_endpoint: oauth_token_endpoint(entry.provider)?.to_string(),
        client_id: entry.client_id.clone(),
        client_secret,
        redirect_uri: entry.redirect_uri.clone(),
        code: Some(Zeroizing::new(code)),
        code_verifier: Some(entry.pkce_verifier.clone()),
        refresh_token: None,
        grant_type: "authorization_code".to_string(),
        proxy: proxy_frame,
        timeout_ms: 60_000,
    };
    let token = run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await?;
    state.ensure_session_epoch(epoch)?;

    let channel_id = request
        .channel_id
        .clone()
        .or_else(|| entry.channel_id.clone())
        .unwrap_or(new_mail_channel_id()?);
    let expires_at = token
        .expires_in
        .map(|seconds| now.saturating_add((seconds as i64).saturating_mul(1000)));
    let bundle = MailCredentialBundle {
        access_token: Some(token.access_token.to_string()),
        refresh_token: token.refresh_token.as_ref().map(|value| value.to_string()),
        client_secret: request
            .client_secret
            .clone()
            .or_else(|| entry.client_secret.as_ref().map(|value| value.to_string())),
        token_type: token.token_type.clone(),
        expires_at,
        scope: token.scope.clone(),
        password: None,
        bearer_token: None,
    };
    let response = state.with_session(|session| {
        if request
            .mailbox_entity_id
            .as_deref()
            .map(|value| value != entry.mailbox_entity_id)
            .unwrap_or(false)
        {
            return Err(IpcError::invalid_argument("OAuth 回调邮箱与挂起态不一致"));
        }
        let existing = if entry.channel_id.is_some() || request.channel_id.is_some() {
            Some(repo::get_mail_channel_record(&session.db, &channel_id)?)
        } else {
            None
        };
        let mut bundle = bundle.clone();
        if let Some(existing) = existing.as_ref() {
            if existing.protocol != entry.provider
                || existing.mailbox_entity_id != entry.mailbox_entity_id
            {
                return Err(IpcError::invalid_argument("OAuth 回调通道与挂起态不一致"));
            }
            if bundle.refresh_token.is_none() {
                if let Ok(Some(old)) = read_mail_bundle(session, existing) {
                    bundle.refresh_token = old.refresh_token.clone();
                }
            }
            let outcome = (|| -> Result<MailOAuthCompleteResponse, IpcError> {
                let reference = seal_mail_bundle(session, &channel_id, entry.provider, &bundle)?;
                let patch = repo::MailCredentialPatch {
                    reference,
                    format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                    reauth_required: Some(false),
                };
                let record = repo::commit_mail_oauth_credential(
                    &session.db,
                    &session.cold,
                    &channel_id,
                    existing.cred_version,
                    patch,
                    Some(entry.client_id.as_str()),
                    Some(entry.redirect_uri.as_str()),
                )?;
                let view = repo::get_mail_channel(&session.db, &channel_id)?;
                Ok(MailOAuthCompleteResponse {
                    channel: view,
                    session_epoch: epoch,
                    cred_version: record.cred_version,
                    receipt: Some(build_mutation_receipt(
                        session,
                        vec![MutationDomain::Mail],
                        Vec::new(),
                        None,
                    )?),
                })
            })();
            return match outcome {
                Ok(response) => Ok(response),
                Err(cause) => Err(mark_oauth_reauth_on_failure(
                    &session.db,
                    &channel_id,
                    existing.cred_version,
                    cause,
                )),
            };
        } else {
            let reference = seal_mail_bundle(session, &channel_id, entry.provider, &bundle)?;
            let patch = repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: Some(false),
            };
            let upsert = UpsertMailChannelRequest {
                id: Some(channel_id.clone()),
                mailbox_entity_id: entry.mailbox_entity_id.clone(),
                protocol: entry.provider,
                host: None,
                port: None,
                tls_mode: MailChannelTlsMode::ImplicitTls,
                username: None,
                secret_plaintext: None,
                credential_ref: None,
                proxy_node_id: entry.proxy_node_id.clone(),
                folder: request.folder.clone().or_else(|| entry.folder.clone()),
                cache_days: request.cache_days.or(entry.cache_days),
                expected_channel_version: None,
                oauth_client_id: Some(entry.client_id.clone()),
                oauth_client_secret: None,
                oauth_redirect_uri: Some(entry.redirect_uri.clone()),
                worker_endpoint_url: None,
            };
            let view = repo::upsert_mail_channel_with_credential(
                &session.db,
                &session.cold,
                &upsert,
                patch,
            )?;
            let cred_version = view.channel.cred_version;
            Ok(MailOAuthCompleteResponse {
                channel: view,
                session_epoch: epoch,
                cred_version,
                receipt: Some(build_mutation_receipt(
                    session,
                    vec![MutationDomain::Mail],
                    Vec::new(),
                    None,
                )?),
            })
        }
    })?;
    Ok(response)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_oauth_complete(
    state: State<'_, VaultRuntime>,
    request: MailOAuthCompleteRequest,
) -> Result<MailOAuthCompleteResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    let entry = state.take_oauth_pending(&request.state, now)?;
    if let Some(channel_id) = request.channel_id.as_deref() {
        if entry
            .channel_id
            .as_deref()
            .map(|expected| expected != channel_id)
            .unwrap_or(false)
        {
            return Err(IpcError::invalid_argument(
                "channel_id 与 OAuth 挂起态不一致",
            ));
        }
    }
    if let Some(mailbox) = request.mailbox_entity_id.as_deref() {
        if mailbox != entry.mailbox_entity_id {
            return Err(IpcError::invalid_argument(
                "mailbox_entity_id 与 OAuth 挂起态不一致",
            ));
        }
    }
    if let (Some(proxy_id), Some(expected)) = (
        request.proxy_node_id.as_deref(),
        entry.proxy_node_id.as_deref(),
    ) {
        if proxy_id != expected {
            return Err(IpcError::invalid_argument(
                "proxy_node_id 与 OAuth 挂起态不一致",
            ));
        }
    }
    if let Some(client_id) = request.client_id.as_deref() {
        if client_id != entry.client_id {
            return Err(IpcError::invalid_argument(
                "client_id 与 OAuth 挂起态不一致",
            ));
        }
    }
    let code = parse_oauth_callback(&request.callback_url, &entry.redirect_uri, &request.state)?;
    let epoch = entry.session_epoch;
    oauth_complete_with_state(&state, epoch, request, entry, code).await
}

fn oauth_refresh_blocking(
    app: &tauri::AppHandle,
    channel_id: &str,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let state = app.state::<VaultRuntime>();
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let snapshot = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        if !matches!(
            record.protocol,
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
        ) {
            return Err(IpcError::invalid_argument("通道不是 OAuth2 邮箱通道"));
        }
        ensure_proxy_for_isolated_group(
            session.db.conn(),
            &record.mailbox_entity_id,
            record.proxy_node_id.as_deref(),
        )?;
        let proxy_id = record
            .proxy_node_id
            .as_deref()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少代理绑定"))?;
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少凭据"))?;
        let refresh_token = bundle
            .refresh_token
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| IpcError::conflict("OAuth refresh_token 缺失，请重新授权"))?;
        Ok((record, proxy, bundle, refresh_token))
    })?;
    let (record, proxy, old_bundle, refresh_token) = snapshot;
    let _guard = state.try_acquire_oauth_refresh(channel_id, record.cred_version)?;
    let client_secret = old_bundle.client_secret.clone().map(Zeroizing::new);
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(record.protocol)?,
        token_endpoint: oauth_token_endpoint(record.protocol)?.to_string(),
        client_id: record
            .oauth_client_id
            .clone()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少 client_id"))?,
        client_secret,
        redirect_uri: record
            .oauth_redirect_uri
            .clone()
            .unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
        code: None,
        code_verifier: None,
        refresh_token: Some(Zeroizing::new(refresh_token)),
        grant_type: "refresh_token".to_string(),
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 60_000,
    };
    let token = match run_oauth_token(&state, epoch, frame) {
        Ok(token) => token,
        Err(cause) => {
            return state.with_session(
                |session| match repo::mark_mail_channel_reauth_required_cas(
                    &session.db,
                    channel_id,
                    record.cred_version,
                ) {
                    Ok(_) => Err(cause),
                    Err(mark_err) => Err(merge_oauth_failure(cause, mark_err)),
                },
            );
        }
    };
    state.ensure_session_epoch(epoch)?;
    commit_oauth_refresh_result(&state, channel_id, &record, &old_bundle, &token, now)
}

/// OAuth 失败统一收口：按失败尝试所用的 `cred_version` CAS 标记 reauth；
/// 标记自身失败时绝不吞错，而是把两段错误上下文合并返回。
fn merge_oauth_failure(cause: IpcError, mark_err: repo::RepoError) -> IpcError {
    IpcError {
        code: cause.code,
        message: format!("{}；标记 reauth_required 失败: {mark_err}", cause.message),
        detail: cause.detail,
    }
}

pub(crate) fn mark_oauth_reauth_on_failure(
    db: &crate::core::storage::sqlcipher::SqlCipherDb,
    channel_id: &str,
    expected_cred_version: u64,
    cause: IpcError,
) -> IpcError {
    match repo::mark_mail_channel_reauth_required_cas(db, channel_id, expected_cred_version) {
        Ok(_) => cause,
        Err(mark_err) => merge_oauth_failure(cause, mark_err),
    }
}

pub(crate) fn commit_oauth_refresh_result(
    state: &VaultRuntime,
    channel_id: &str,
    record: &MailChannelRecord,
    old_bundle: &MailCredentialBundle,
    token: &bridge::OAuthTokenOutcome,
    now: i64,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let expires_at = token
        .expires_in
        .map(|seconds| now.saturating_add((seconds as i64).saturating_mul(1000)));
    let bundle = MailCredentialBundle {
        access_token: Some(token.access_token.to_string()),
        refresh_token: merge_refresh_token(
            token.refresh_token.as_ref().map(|value| value.as_str()),
            old_bundle.refresh_token.as_deref(),
        ),
        client_secret: old_bundle.client_secret.clone(),
        token_type: token.token_type.clone().or(old_bundle.token_type.clone()),
        expires_at,
        scope: token.scope.clone().or(old_bundle.scope.clone()),
        password: None,
        bearer_token: None,
    };
    let result = state.with_session(|session| {
        let outcome = (|| -> Result<MailChannelRecord, IpcError> {
            let reference = seal_mail_bundle(session, channel_id, record.protocol, &bundle)?;
            let patch = repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: Some(false),
            };
            repo::commit_mail_oauth_credential(
                &session.db,
                &session.cold,
                channel_id,
                record.cred_version,
                patch,
                record.oauth_client_id.as_deref(),
                record.oauth_redirect_uri.as_deref(),
            )
            .map_err(IpcError::from)
        })();
        match outcome {
            Ok(record) => {
                let receipt =
                    build_mutation_receipt(session, vec![MutationDomain::Mail], Vec::new(), None)?;
                Ok((record, receipt))
            }
            Err(cause) => Err(mark_oauth_reauth_on_failure(
                &session.db,
                channel_id,
                record.cred_version,
                cause,
            )),
        }
    });
    match result {
        Ok((record, receipt)) => Ok(MailOAuthRefreshResponse {
            channel_id: channel_id.to_string(),
            cred_version: record.cred_version,
            reauth_required: record.reauth_required,
            refreshed_at: now,
            receipt: Some(receipt),
        }),
        Err(err) => Err(err),
    }
}

async fn oauth_refresh_with_state(
    state: &VaultRuntime,
    channel_id: &str,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let snapshot = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        if !matches!(
            record.protocol,
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
        ) {
            return Err(IpcError::invalid_argument("通道不是 OAuth2 邮箱通道"));
        }
        ensure_proxy_for_isolated_group(
            session.db.conn(),
            &record.mailbox_entity_id,
            record.proxy_node_id.as_deref(),
        )?;
        let proxy_id = record
            .proxy_node_id
            .as_deref()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少代理绑定"))?;
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少凭据"))?;
        let refresh_token = bundle
            .refresh_token
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| IpcError::conflict("OAuth refresh_token 缺失，请重新授权"))?;
        Ok((record, proxy, bundle, refresh_token))
    })?;
    let (record, proxy, old_bundle, refresh_token) = snapshot;
    let _guard = state.try_acquire_oauth_refresh(channel_id, record.cred_version)?;
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(record.protocol)?,
        token_endpoint: oauth_token_endpoint(record.protocol)?.to_string(),
        client_id: record
            .oauth_client_id
            .clone()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少 client_id"))?,
        client_secret: old_bundle.client_secret.clone().map(Zeroizing::new),
        redirect_uri: record
            .oauth_redirect_uri
            .clone()
            .unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
        code: None,
        code_verifier: None,
        refresh_token: Some(Zeroizing::new(refresh_token)),
        grant_type: "refresh_token".to_string(),
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 60_000,
    };
    let token = match run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await
    {
        Ok(token) => token,
        Err(cause) => {
            return state.with_session(
                |session| match repo::mark_mail_channel_reauth_required_cas(
                    &session.db,
                    channel_id,
                    record.cred_version,
                ) {
                    Ok(_) => Err(cause),
                    Err(mark_err) => Err(merge_oauth_failure(cause, mark_err)),
                },
            );
        }
    };
    state.ensure_session_epoch(epoch)?;
    commit_oauth_refresh_result(state, channel_id, &record, &old_bundle, &token, now)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_oauth_refresh(
    state: State<'_, VaultRuntime>,
    request: MailOAuthRefreshRequest,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    oauth_refresh_with_state(&state, &request.channel_id).await
}

pub(crate) fn choose_remote_image_proxy(
    bound_proxy: Option<&str>,
    requested_proxy: Option<&str>,
) -> Result<String, IpcError> {
    match bound_proxy {
        Some(bound) => {
            if let Some(requested) = requested_proxy {
                if requested != bound {
                    return Err(IpcError::new(
                        IpcErrorCode::Forbidden,
                        "消息所属通道已绑定代理，禁止覆盖 proxy_node_id",
                    ));
                }
            }
            Ok(bound.to_string())
        }
        None => requested_proxy
            .map(str::to_string)
            .ok_or_else(|| IpcError::validation_failed("拉取远程图片必须显式绑定代理节点")),
    }
}

pub(crate) fn merge_refresh_token(
    new_token: Option<&str>,
    old_token: Option<&str>,
) -> Option<String> {
    new_token
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| old_token.map(str::to_string))
}

async fn fetch_remote_images_with_state(
    state: &VaultRuntime,
    request: FetchMailRemoteImagesRequest,
) -> Result<FetchMailRemoteImagesResponse, IpcError> {
    let epoch = state.session_epoch();
    let (plan, proxy) = state.with_session(|session| {
        let plan = ingest::remote_image_plan(
            &session.db,
            &session.cold,
            &request.message_id,
            request.expected_sanitized_html_sha256.as_deref(),
        )?;
        let (bound_proxy, mailbox_entity_id) = match plan.channel_id.as_deref() {
            Some(channel_id) => {
                let record = repo::get_mail_channel_record(&session.db, channel_id)?;
                (record.proxy_node_id, Some(record.mailbox_entity_id))
            }
            None => (None, None),
        };
        if let Some(mb_id) = mailbox_entity_id.as_deref() {
            ensure_proxy_for_isolated_group(
                session.db.conn(),
                mb_id,
                bound_proxy.as_deref().or(request.proxy_node_id.as_deref()),
            )?;
        }
        let effective_proxy =
            choose_remote_image_proxy(bound_proxy.as_deref(), request.proxy_node_id.as_deref())?;
        repo::validate_mail_proxy(&session.db, &effective_proxy, true)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, &effective_proxy)?;
        Ok((plan, proxy))
    })?;
    if plan.slots.is_empty() {
        return Ok(FetchMailRemoteImagesResponse {
            session_epoch: epoch,
            message_id: request.message_id,
            sanitized_html_sha256: plan.sanitized_html_sha256,
            images: Vec::new(),
            failed_slots: Vec::new(),
            total_bytes: 0,
            total_frame_pixels: 0,
        });
    }
    let frame = bridge::RemoteImagesFrame {
        slots: plan.slots,
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 30_000,
    };
    let outcome = run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.fetch_remote_images(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await?;
    state.ensure_session_epoch(epoch)?;
    Ok(FetchMailRemoteImagesResponse {
        session_epoch: epoch,
        message_id: request.message_id,
        sanitized_html_sha256: plan.sanitized_html_sha256,
        images: outcome
            .images
            .into_iter()
            .map(|image| FetchedMailRemoteImage {
                slot_index: image.slot_index,
                mime: image.mime,
                data_uri: image.data_uri,
                width: image.width,
                height: image.height,
                byte_len: image.byte_len,
                total_frame_pixels: image.total_frame_pixels,
            })
            .collect(),
        failed_slots: outcome
            .failed_slots
            .into_iter()
            .map(|failure| MailRemoteImageFailure {
                slot_index: failure.slot_index,
                reason: failure.reason,
            })
            .collect(),
        total_bytes: outcome.total_bytes,
        total_frame_pixels: outcome.total_frame_pixels,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_fetch_remote_images(
    state: State<'_, VaultRuntime>,
    request: FetchMailRemoteImagesRequest,
) -> Result<FetchMailRemoteImagesResponse, IpcError> {
    fetch_remote_images_with_state(&state, request).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_eml(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ImportEmlRequest,
) -> Result<ImportEmlResponse, IpcError> {
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let raw = match (
        request.raw_eml_text.as_deref(),
        request.raw_eml_base64.as_deref(),
    ) {
        (Some(text), _) if !text.trim().is_empty() => text.as_bytes().to_vec(),
        (_, Some(base64)) if !base64.trim().is_empty() => bridge::base64_decode(base64)?,
        _ => {
            return Err(IpcError::invalid_argument(
                "raw_eml_text 与 raw_eml_base64 至少提供一个非空值",
            ))
        }
    };
    let (outcome, receipt) = state.with_session(|session| {
        state.ensure_session_epoch(epoch)?;
        let outcome = ingest::ingest_eml(
            &session.db,
            &session.cold,
            &request.mailbox_entity_id,
            request.channel_id.as_deref(),
            &raw,
            now,
        )?;
        if let Some(pending) = outcome.pending_otp.as_ref() {
            if let Some(channel_id) = request.channel_id.as_deref() {
                let current = repo::get_mail_channel(&session.db, channel_id)?;
                if current.channel.channel_version < 1 {
                    return Err(IpcError::conflict("邮件通道版本失效，已拒绝推送 OTP 事件"));
                }
            }
            state.ensure_session_epoch(epoch)?;
            app.emit("vault://mail-otp", pending.banner(epoch))
                .map_err(join_error)?;
        }
        let receipt =
            build_mutation_receipt(session, vec![MutationDomain::Mail], Vec::new(), None)?;
        Ok((outcome, receipt))
    })?;
    Ok(ImportEmlResponse {
        has_otp: outcome.has_otp,
        duplicate: outcome.duplicate,
        blocked_resource_count: outcome.blocked_resource_count,
        message: outcome.message,
        receipt: Some(receipt),
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_search_mail_messages(
    state: State<'_, VaultRuntime>,
    query: MailSearchQuery,
) -> Result<Page<crate::ipc::MailMessageListItem>, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        repo::purge_expired_otp(
            &session.db,
            &session.cold,
            query.mailbox_entity_id.as_deref(),
            now,
        )?;
        repo::search_mail_messages(&session.db, &query, now).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_mail_sanitized_body(
    state: State<'_, VaultRuntime>,
    request: GetMailSanitizedBodyRequest,
) -> Result<MailSanitizedBodyResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        let _ = repo::purge_expired_otp(&session.db, &session.cold, None, now);
        ingest::get_sanitized_body(&session.db, &session.cold, &request, now)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mark_mail_read(
    state: State<'_, VaultRuntime>,
    request: MarkMailReadRequest,
) -> Result<MailMessage, IpcError> {
    state.with_session(|session| repo::mark_mail_read(&session.db, &request).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_soft_delete_mail(
    state: State<'_, VaultRuntime>,
    request: SoftDeleteMailRequest,
) -> Result<SoftDeleteMailResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::soft_delete_mail(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![MutationDomain::Mail],
            Vec::new(),
            None,
        )?);
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_create_appeal_from_mail(
    state: State<'_, VaultRuntime>,
    request: CreateAppealFromMailRequest,
) -> Result<AppealLog, IpcError> {
    state.with_session(|session| {
        repo::create_appeal_from_mail(&session.db, &request).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_discover_unmanaged_accounts(
    state: State<'_, VaultRuntime>,
    request: DiscoverUnmanagedMailRequest,
) -> Result<DiscoverUnmanagedMailResponse, IpcError> {
    state.with_session(|session| ingest::discover_unmanaged(&session.db, &session.cold, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_active_mail_otp(
    state: State<'_, VaultRuntime>,
    request: GetActiveMailOtpRequest,
) -> Result<Option<MailOtpBannerDto>, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        let epoch = state.session_epoch();
        ingest::active_otp_banner(
            &session.db,
            &session.cold,
            request.mailbox_entity_id.as_deref(),
            epoch,
            now,
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mailbox_accounts(
    state: State<'_, VaultRuntime>,
    request: ListMailboxAccountsRequest,
) -> Result<Vec<crate::ipc::MailboxBoundAccountSummary>, IpcError> {
    state.with_session(|session| {
        repo::list_mailbox_accounts(&session.db, request.mailbox_entity_id.as_deref())
            .map_err(Into::into)
    })
}

/// ADV-07：跨隔离组（cross_group_isolation = 1）邮箱未配置独立代理时，硬阻断一切联网同步/授权。
pub(crate) fn ensure_proxy_for_isolated_group(
    conn: &rusqlite::Connection,
    mailbox_entity_id: &str,
    proxy_node_id: Option<&str>,
) -> Result<(), IpcError> {
    if proxy_node_id.is_some_and(|p| !p.trim().is_empty()) {
        return Ok(());
    }
    use rusqlite::OptionalExtension;
    let isolated: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM entity_groups eg              JOIN groups g ON g.id = eg.group_id              WHERE eg.entity_id = ?1 AND g.cross_group_isolation = 1              LIMIT 1;",
            rusqlite::params![mailbox_entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(format!("查询邮箱隔离组策略失败: {err}")))?;
    if isolated.is_some() {
        return Err(IpcError {
            code: crate::ipc::IpcErrorCode::Forbidden,
            message: "跨隔离组邮箱必须配置独立代理后才允许联网同步".to_string(),
            detail: Some("PROXY_REQUIRED_FOR_ISOLATED_GROUP".to_string()),
        });
    }
    Ok(())
}

#[cfg(test)]
mod zeroize_contract_tests {
    use super::*;

    #[test]
    fn p1_11_mail_credential_bundle_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<MailCredentialBundle>();
    }
}

#[cfg(test)]
mod adv07_isolation_tests {
    use super::ensure_proxy_for_isolated_group;
    use crate::ipc::IpcErrorCode;

    #[test]
    fn blocks_isolated_group_mailbox_without_proxy() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE groups (id TEXT PRIMARY KEY, cross_group_isolation INTEGER NOT NULL);              CREATE TABLE entity_groups (entity_id TEXT NOT NULL, group_id TEXT NOT NULL);              INSERT INTO groups (id, cross_group_isolation) VALUES ('grp_iso', 1), ('grp_open', 0);              INSERT INTO entity_groups (entity_id, group_id) VALUES ('mb_iso', 'grp_iso'), ('mb_open', 'grp_open');",
        )
        .unwrap();

        let err = ensure_proxy_for_isolated_group(&conn, "mb_iso", None).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("PROXY_REQUIRED_FOR_ISOLATED_GROUP"));

        assert!(ensure_proxy_for_isolated_group(&conn, "mb_iso", Some("prx_1")).is_ok());
        assert!(ensure_proxy_for_isolated_group(&conn, "mb_open", None).is_ok());
    }
}
