//! Wave R4-8 · 统一 AI Provider 管理、连通性测试与脱敏会话/Trace 查询 IPC 命令。
//!
//! 铁律：
//! * `vault_ai_upsert_provider` 仅接受 `credential_entity_id` 指针或 `None`，严禁接收任何明文 API Key；
//! * 全防窥态下禁止新增/编辑或测试 L2 外部 Provider（返回 `PRIVACY_MASK_BLOCKED`），L1 回环允许。

use tauri::State;

use crate::core::ai_provider;
use crate::core::storage::sqlcipher::repo::ai_provider as repo_ai;
use crate::ipc::{
    AiProviderDto, AiSessionDto, AiTraceDto, DeleteAiProviderRequest, DeleteAiProviderResponse,
    IpcError, IpcErrorCode, ListAiSessionsQuery, ListAiTracesQuery, TestAiProviderRequest,
    TestAiProviderResponse, UpsertAiProviderRequest,
};
use crate::runtime::VaultRuntime;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_providers(state: State<'_, VaultRuntime>) -> Result<Vec<AiProviderDto>, IpcError> {
    state.with_session(|session| Ok(repo_ai::list_ai_providers(&session.db)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_upsert_provider(
    state: State<'_, VaultRuntime>,
    request: UpsertAiProviderRequest,
) -> Result<AiProviderDto, IpcError> {
    ai_provider::assert_privacy_mask_allows_provider(request.protocol, &request.base_url)?;
    ai_provider::parse_and_validate_endpoint(request.protocol, &request.base_url)?;
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| Ok(repo_ai::upsert_ai_provider(&session.db, &request, now_ms)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_delete_provider(
    state: State<'_, VaultRuntime>,
    request: DeleteAiProviderRequest,
) -> Result<DeleteAiProviderResponse, IpcError> {
    state.with_session(|session| {
        if let Some(provider) = repo_ai::get_ai_provider(&session.db, &request.id)? {
            ai_provider::assert_privacy_mask_allows_provider(
                provider.protocol,
                &provider.base_url,
            )?;
        }
        let deleted = repo_ai::delete_ai_provider(&session.db, &request.id)?;
        Ok(DeleteAiProviderResponse {
            id: request.id,
            deleted,
        })
    })
}

async fn test_provider_async(
    runtime: &VaultRuntime,
    request: TestAiProviderRequest,
) -> Result<TestAiProviderResponse, IpcError> {
    // 阶段 1 · 短持锁预备
    let now_ms = crate::mail::parser::now_millis();
    let (provider_snapshot, prep_res) = runtime.with_session(|session| {
        let provider = repo_ai::get_ai_provider(&session.db, &request.id)?
            .ok_or_else(|| IpcError::not_found(format!("未找到 AI Provider: {}", request.id)))?;
        let prep = ai_provider::prepare_provider_connection_test(session, &provider, now_ms);
        Ok((provider, prep))
    })?;

    let prepared = match prep_res {
        Ok(p) => p,
        Err(err) => {
            return ai_provider::map_chat_result_to_test_response(&provider_snapshot, Err(err));
        }
    };

    // 阶段 2 · 无锁后台出网（不持有 VaultRuntime 会话锁）
    let executed = tauri::async_runtime::spawn_blocking(move || {
        ai_provider::execute_prepared_invocation(prepared)
    })
    .await
    .map_err(|err| {
        IpcError::new(
            IpcErrorCode::Internal,
            format!("AI Provider 连通性探测后台任务失败: {err}"),
        )
    })?;

    // 阶段 3 · 重获短锁写 Trace 并映射响应（出网期间锁屏则直接返回 CryptoLocked 且不落盘）
    let done_ms = crate::mail::parser::now_millis();
    let chat_res = runtime.with_session(|session| {
        Ok(ai_provider::finalize_ai_invocation(session, executed, done_ms))
    })?;
    ai_provider::map_chat_result_to_test_response(&provider_snapshot, chat_res)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_ai_test_provider(
    state: State<'_, VaultRuntime>,
    request: TestAiProviderRequest,
) -> Result<TestAiProviderResponse, IpcError> {
    test_provider_async(state.inner(), request).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_sessions(
    state: State<'_, VaultRuntime>,
    query: Option<ListAiSessionsQuery>,
) -> Result<Vec<AiSessionDto>, IpcError> {
    let limit = query.and_then(|q| q.limit).unwrap_or(20);
    state.with_session(|session| Ok(repo_ai::list_ai_sessions(&session.db, limit)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_traces(
    state: State<'_, VaultRuntime>,
    query: Option<ListAiTracesQuery>,
) -> Result<Vec<AiTraceDto>, IpcError> {
    let (provider_id, limit) = match query {
        Some(q) => (q.provider_id, q.limit.unwrap_or(50)),
        None => (None, 50),
    };
    state.with_session(|session| {
        Ok(repo_ai::list_ai_traces(
            &session.db,
            provider_id.as_deref(),
            limit,
        )?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::{AiProviderProtocol, AiProviderSyncScope, AiProxyMode};

    fn temp_vault_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_ai_cmd_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn spawn_gated_ollama_mock(
    ) -> (
        u16,
        mpsc::Receiver<()>,
        mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        let port = listener.local_addr().unwrap().port();
        let (connected_tx, connected_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = connected_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                let body = r#"{"message":{"content":"PONG"},"prompt_eval_count":5,"eval_count":2}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        (port, connected_rx, release_tx, handle)
    }

    fn insert_ollama_provider(
        runtime: &VaultRuntime,
        base_url: String,
        model_id: &str,
    ) -> AiProviderDto {
        let now_ms = crate::mail::parser::now_millis();
        runtime
            .with_session(|session| {
                Ok(repo_ai::upsert_ai_provider(
                    &session.db,
                    &UpsertAiProviderRequest {
                        id: None,
                        name: format!("Mock Ollama {model_id}"),
                        protocol: AiProviderProtocol::OllamaNative,
                        base_url,
                        model_id: model_id.to_string(),
                        fast_model_id: None,
                        credential_entity_id: None,
                        proxy_mode: AiProxyMode::Direct,
                        proxy_url: None,
                        timeout_ms: Some(5_000),
                        max_tokens: Some(64),
                        daily_token_limit: Some(0),
                        is_default: true,
                        enabled: true,
                        sync_scope: AiProviderSyncScope::LocalOnly,
                    },
                    now_ms,
                )?)
            })
            .expect("insert ollama provider")
    }

    #[test]
    fn test_provider_async_releases_vault_lock_during_network_io_and_persists_trace() {
        let dir = temp_vault_dir("async_lock_free");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = Arc::new(VaultRuntime::open_dev(&dir, keys).unwrap());

        let (port, connected_rx, release_tx, mock_handle) = spawn_gated_ollama_mock();
        let prov = insert_ollama_provider(
            &runtime,
            format!("http://127.0.0.1:{port}"),
            "gemma4:27b-q4_k_m",
        );

        let rt_clone = Arc::clone(&runtime);
        let prov_id = prov.id.clone();
        let probe_handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(test_provider_async(
                &rt_clone,
                TestAiProviderRequest { id: prov_id },
            ))
        });

        connected_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("mock server should receive probe connection");

        // 探测处于网络等待期间，金库会话锁必须处于释放状态，可立即重入
        runtime
            .with_session(|_| Ok(()))
            .expect("vault session lock must NOT be held during network IO");

        let _ = release_tx.send(());
        let resp = probe_handle
            .join()
            .expect("probe thread join")
            .expect("probe should succeed");
        let _ = mock_handle.join();

        assert!(resp.ok, "expected ok=true, got detail={}", resp.detail);
        assert_eq!(resp.provider_id, prov.id);
        assert_eq!(resp.total_tokens, 7);

        let traces = runtime
            .with_session(|session| Ok(repo_ai::list_ai_traces(&session.db, Some(&prov.id), 10)?))
            .expect("list traces");
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].outcome, "ok");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_provider_async_returns_crypto_locked_if_vault_locks_in_flight() {
        let dir = temp_vault_dir("async_lock_in_flight");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = Arc::new(VaultRuntime::open_dev(&dir, keys).unwrap());

        let (port, connected_rx, release_tx, mock_handle) = spawn_gated_ollama_mock();
        let prov = insert_ollama_provider(
            &runtime,
            format!("http://127.0.0.1:{port}"),
            "gemma4:27b-q4_k_m",
        );

        let rt_clone = Arc::clone(&runtime);
        let prov_id = prov.id.clone();
        let probe_handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(test_provider_async(
                &rt_clone,
                TestAiProviderRequest { id: prov_id },
            ))
        });

        connected_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("mock server should receive probe connection");

        // 探测在网等待期间锁屏
        runtime.lock();
        let _ = release_tx.send(());

        let err = probe_handle
            .join()
            .expect("probe thread join")
            .expect_err("probe must fail with CryptoLocked when vault locks in flight");
        let _ = mock_handle.join();

        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_provider_async_blocks_ollama_cloud_before_network() {
        let dir = temp_vault_dir("async_block_cloud");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let prov = insert_ollama_provider(
            &runtime,
            "http://127.0.0.1:1".to_string(),
            "qwen3:32b-cloud",
        );

        let err = tauri::async_runtime::block_on(test_provider_async(
            &runtime,
            TestAiProviderRequest { id: prov.id },
        ))
        .expect_err("ollama :cloud model must be blocked before network");

        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(err.detail.as_deref(), Some("OLLAMA_CLOUD_MODEL_BLOCKED"));

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
