/**
 * Wave R4-4 · 独立 IP 健康探测沙盒与内向受控 Search MCP 最小 IPC 桥接。
 *
 * 严格与 `src-tauri/src/ipc.rs` 及 `commands/net_probe.rs` / `commands/inward_search.rs` 对齐；
 * 纯浏览器预览态下安全降级（不发网络请求、不报错）。
 */

export interface NetProbeStatusDto {
  enabled: boolean;
  vault_locked: boolean;
  last_probe_at_ms?: number | null;
  last_status_code?: number | null;
}

export interface SetNetProbeEnabledRequest {
  enabled: boolean;
}

export interface NetProbeRunRequest {
  url: string;
  timeout_ms?: number;
}

export interface NetProbeRunResponse {
  url: string;
  resolved_ip: string;
  status_code: number;
  latency_ms: number;
  bytes_read: number;
  tls_protocol: string;
  probed_at_ms: number;
}

export interface InwardSearchStatusDto {
  enabled: boolean;
  vault_locked: boolean;
  endpoint_url: string;
  last_query_at_ms?: number | null;
}

export interface SetInwardSearchEnabledRequest {
  enabled: boolean;
  endpoint_url?: string;
}

export interface InwardSearchQueryRequest {
  query: string;
  limit?: number;
  endpoint_url?: string;
}

export interface InwardSearchHitDto {
  title: string;
  url: string;
  snippet: string;
}

export interface InwardSearchQueryResponse {
  endpoint_url: string;
  sanitized_query: string;
  redacted_count: number;
  status_code: number;
  hits: InwardSearchHitDto[];
  queried_at_ms: number;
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

export async function getNetProbeStatus(): Promise<NetProbeStatusDto> {
  if (!hasTauriRuntime()) {
    return {
      enabled: false,
      vault_locked: false,
      last_probe_at_ms: null,
      last_status_code: null,
    };
  }
  return invokeTauri<NetProbeStatusDto>("vault_net_probe_status");
}

export async function setNetProbeEnabled(
  request: SetNetProbeEnabledRequest,
): Promise<NetProbeStatusDto> {
  if (!hasTauriRuntime()) {
    return {
      enabled: request.enabled,
      vault_locked: false,
      last_probe_at_ms: null,
      last_status_code: null,
    };
  }
  return invokeTauri<NetProbeStatusDto>("vault_net_probe_set_enabled", { request });
}

export async function runNetProbe(request: NetProbeRunRequest): Promise<NetProbeRunResponse> {
  if (!hasTauriRuntime()) {
    return {
      url: request.url,
      resolved_ip: "0.0.0.0",
      status_code: 0,
      latency_ms: 0,
      bytes_read: 0,
      tls_protocol: "preview-disabled",
      probed_at_ms: Date.now(),
    };
  }
  return invokeTauri<NetProbeRunResponse>("vault_net_probe_run", { request });
}

export async function getInwardSearchStatus(): Promise<InwardSearchStatusDto> {
  if (!hasTauriRuntime()) {
    return {
      enabled: false,
      vault_locked: false,
      endpoint_url: "https://api.duckduckgo.com/",
      last_query_at_ms: null,
    };
  }
  return invokeTauri<InwardSearchStatusDto>("vault_inward_search_status");
}

export async function setInwardSearchEnabled(
  request: SetInwardSearchEnabledRequest,
): Promise<InwardSearchStatusDto> {
  if (!hasTauriRuntime()) {
    return {
      enabled: request.enabled,
      vault_locked: false,
      endpoint_url: request.endpoint_url ?? "https://api.duckduckgo.com/",
      last_query_at_ms: null,
    };
  }
  return invokeTauri<InwardSearchStatusDto>("vault_inward_search_set_enabled", { request });
}

export async function queryInwardSearch(
  request: InwardSearchQueryRequest,
): Promise<InwardSearchQueryResponse> {
  if (!hasTauriRuntime()) {
    return {
      endpoint_url: request.endpoint_url ?? "https://api.duckduckgo.com/",
      sanitized_query: request.query,
      redacted_count: 0,
      status_code: 0,
      hits: [],
      queried_at_ms: Date.now(),
    };
  }
  return invokeTauri<InwardSearchQueryResponse>("vault_inward_search_query", { request });
}
