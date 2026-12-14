/**
 * Wave R4-8 · 统一 AI Provider 管理、连通性测试与脱敏会话/Trace 查询 IPC 桥接。
 *
 * 严格与 `src-tauri/src/ipc.rs` 及 `src-tauri/src/commands/ai_provider.rs` 对齐：
 * - 严禁传递任何明文 API Key，仅传递金库凭据指针 `credential_entity_id`；
 * - 纯浏览器预览态下安全降级（不发网络请求、不报错）。
 */

export type AiProviderProtocol = "ollama_native" | "openai_compat" | "anthropic" | "gemini";
export type AiProxyMode = "direct" | "http_connect";
export type AiProviderSyncScope = "local_only" | "vault_synced";

export interface AiProviderDto {
  id: string;
  name: string;
  protocol: AiProviderProtocol;
  base_url: string;
  model_id: string;
  fast_model_id?: string | null;
  credential_entity_id?: string | null;
  proxy_mode: AiProxyMode;
  proxy_url?: string | null;
  timeout_ms: number;
  max_tokens: number;
  daily_token_limit: number;
  is_default: boolean;
  enabled: boolean;
  sync_scope: AiProviderSyncScope;
  updated_at: number;
}

export interface UpsertAiProviderRequest {
  id?: string | null;
  name: string;
  protocol: AiProviderProtocol;
  base_url: string;
  model_id: string;
  fast_model_id?: string | null;
  credential_entity_id?: string | null;
  proxy_mode: AiProxyMode;
  proxy_url?: string | null;
  timeout_ms?: number | null;
  max_tokens?: number | null;
  daily_token_limit?: number | null;
  is_default: boolean;
  enabled: boolean;
  sync_scope: AiProviderSyncScope;
}

export interface DeleteAiProviderRequest {
  id: string;
}

export interface DeleteAiProviderResponse {
  id: string;
  deleted: boolean;
}

export interface TestAiProviderRequest {
  id: string;
}

export interface TestAiProviderResponse {
  provider_id: string;
  protocol: AiProviderProtocol;
  model_id: string;
  ok: boolean;
  latency_ms: number;
  total_tokens: number;
  cred_sha256_prefix?: string | null;
  detail: string;
}

export interface AiSessionDto {
  id: string;
  title: string;
  provider_id?: string | null;
  model_id?: string | null;
  message_count: number;
  created_at: number;
  updated_at: number;
}

export interface AiTraceDto {
  id: string;
  session_id?: string | null;
  provider_id?: string | null;
  protocol: string;
  model_id: string;
  route_tier: string;
  outcome: string;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  latency_ms: number;
  cred_sha256_prefix?: string | null;
  airlock_redacted_count: number;
  detail: string;
  created_at: number;
}

export interface ListAiSessionsQuery {
  limit?: number;
}

export interface ListAiTracesQuery {
  provider_id?: string;
  limit?: number;
}

function hasTauriRuntime(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as {
    __TAURI_INTERNALS__?: { invoke?: unknown };
    __TAURI__?: { core?: { invoke?: unknown } };
  };
  return (
    typeof w.__TAURI_INTERNALS__?.invoke === "function" ||
    typeof w.__TAURI__?.core?.invoke === "function"
  );
}

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export function isLoopbackAiProvider(protocol: AiProviderProtocol, baseUrl: string): boolean {
  if (protocol !== "ollama_native") return false;
  const normalized = baseUrl.trim().toLowerCase();
  return (
    normalized.startsWith("http://127.0.0.1") ||
    normalized.startsWith("https://127.0.0.1") ||
    normalized.startsWith("http://localhost") ||
    normalized.startsWith("https://localhost")
  );
}

export async function listAiProviders(): Promise<AiProviderDto[]> {
  if (!hasTauriRuntime()) return [];
  return invokeTauri<AiProviderDto[]>("vault_ai_list_providers");
}

export async function upsertAiProvider(
  request: UpsertAiProviderRequest,
): Promise<AiProviderDto> {
  if (!hasTauriRuntime()) {
    return {
      id: request.id ?? `aiprov_preview_${Date.now()}`,
      name: request.name,
      protocol: request.protocol,
      base_url: request.base_url,
      model_id: request.model_id,
      fast_model_id: request.fast_model_id ?? null,
      credential_entity_id: request.credential_entity_id ?? null,
      proxy_mode: request.proxy_mode,
      proxy_url: request.proxy_url ?? null,
      timeout_ms: request.timeout_ms ?? 25000,
      max_tokens: request.max_tokens ?? 1024,
      daily_token_limit: request.daily_token_limit ?? 0,
      is_default: request.is_default,
      enabled: request.enabled,
      sync_scope: request.sync_scope,
      updated_at: Date.now(),
    };
  }
  return invokeTauri<AiProviderDto>("vault_ai_upsert_provider", { request });
}

export async function deleteAiProvider(
  request: DeleteAiProviderRequest,
): Promise<DeleteAiProviderResponse> {
  if (!hasTauriRuntime()) {
    return { id: request.id, deleted: true };
  }
  return invokeTauri<DeleteAiProviderResponse>("vault_ai_delete_provider", { request });
}

export async function testAiProvider(
  request: TestAiProviderRequest,
): Promise<TestAiProviderResponse> {
  if (!hasTauriRuntime()) {
    return {
      provider_id: request.id,
      protocol: "ollama_native",
      model_id: "preview",
      ok: false,
      latency_ms: 0,
      total_tokens: 0,
      cred_sha256_prefix: null,
      detail: "preview-disabled",
    };
  }
  return invokeTauri<TestAiProviderResponse>("vault_ai_test_provider", { request });
}

export async function listAiSessions(query?: ListAiSessionsQuery): Promise<AiSessionDto[]> {
  if (!hasTauriRuntime()) return [];
  return invokeTauri<AiSessionDto[]>("vault_ai_list_sessions", { query: query ?? null });
}

export async function listAiTraces(query?: ListAiTracesQuery): Promise<AiTraceDto[]> {
  if (!hasTauriRuntime()) return [];
  return invokeTauri<AiTraceDto[]>("vault_ai_list_traces", { query: query ?? null });
}
