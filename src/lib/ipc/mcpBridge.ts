/**
 * Anchor Vault Wave R4-3 · 外向 MCP Server 宿主与 60s 盲句柄授权 IPC 桥接层
 *
 * 铁律：
 * - 100% 沿用 Tauri 原生 invoke，与 src-tauri/src/commands/mcp.rs 及 ipc.rs 逐字段对齐；
 * - 严禁向 vaultStore.svelte.ts 回塞任何新 IPC；
 * - 纯浏览器预览态下安全降级，不报错、不发网络请求；
 * - 锁屏时通过 clearMcpTransientState() 立即清零内存待审请求与瞬态令牌状态。
 */

import { invoke } from "@tauri-apps/api/core";
import { hasTauriRuntime } from "../stores/vaultStore.svelte";

export interface McpAuditEntryDto {
  timestamp_ms: number;
  client_id: string;
  action: string;
  outcome: string;
  detail: string;
}

export type McpClientProfile = "readonly_audit" | "dev_blind_exec" | "admin_curator";

export interface McpClientWhitelistItemDto {
  client_id: string;
  client_name: string;
  token_fingerprint: string;
  added_at_ms: number;
  profile?: McpClientProfile;
  bound_profile_id?: string | null;
  bound_project_scope?: string | null;
}

export interface McpPendingAuthDto {
  request_id: string;
  client_id: string;
  client_name: string;
  entity_id: string;
  target_entity_label: string;
  secret_kind: string;
  env_var_name: string;
  allowed_program: string;
  action_summary: string;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface McpAuthRequestedEvent {
  request_id: string;
  client_name: string;
  action_summary: string;
  target_entity_label: string;
  expires_at_ms: number;
}

export interface McpHostStatusDto {
  enabled: boolean;
  transport: string;
  vault_locked: boolean;
  whitelisted_clients_count: number;
  pending_auth_count: number;
  active_blind_handles_count: number;
  active_leases_count?: number;
  active_register_sessions_count?: number;
  bridge_executable_path?: string;
  recent_audit: McpAuditEntryDto[];
}

export interface McpLeaseDto {
  lease_id: string;
  client_id: string;
  scope: string;
  delivery_level: string;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface RevokeMcpLeasesResponse {
  revoked_leases_count: number;
  revoked_register_sessions_count: number;
  killed_children_count: number;
}

export interface SetMcpEnabledRequest {
  enabled: boolean;
}

export type McpWhitelistAction = "list" | "add" | "remove";

export interface ManageMcpWhitelistRequest {
  action: McpWhitelistAction;
  client_id?: string;
  client_name?: string;
  profile?: McpClientProfile;
}

export interface ManageMcpWhitelistResponse {
  clients: McpClientWhitelistItemDto[];
  issued_handshake_token?: string;
}

export interface ResolveMcpAuthRequest {
  request_id: string;
  approve: boolean;
  ttl_secs?: number;
  grant_lease_minutes?: number;
}

export interface BlindHandleReceiptDto {
  handle_token: string;
  client_id: string;
  entity_id: string;
  secret_kind: string;
  env_var_name: string;
  allowed_program: string;
  expires_at_ms: number;
}

export interface ResolveMcpAuthResponse {
  request_id: string;
  approved: boolean;
  blind_handle?: BlindHandleReceiptDto;
}

export interface ExecBlindHandleRequest {
  handle_token: string;
  client_id: string;
  program: string;
  args: string[];
  timeout_secs?: number;
}

export interface ExecBlindHandleResponse {
  exit_code: number;
  stdout: string;
  stderr: string;
  redacted_count: number;
  timed_out: boolean;
  executed_at_ms: number;
}

export const MCP_OUTWARD_TOOL_WHITELIST: readonly string[] = [
  "vault.list_entities_summary",
  "vault.get_entity_metadata",
  "vault.check_risk_propagation",
  "vault.propose_change",
  "vault.request_blind_handle",
  "exec.cli",
  "exec.http",
  "auth.ephemeral",
  "control.lease",
  "session.register",
  "control.capabilities",
];

function previewDefaultStatus(enabled = false): McpHostStatusDto {
  return {
    enabled,
    transport: "stdio",
    vault_locked: false,
    whitelisted_clients_count: 0,
    pending_auth_count: 0,
    active_blind_handles_count: 0,
    active_leases_count: 0,
    active_register_sessions_count: 0,
    recent_audit: [],
  };
}

let previewStatusState = previewDefaultStatus(false);
let previewClientsState: McpClientWhitelistItemDto[] = [];

export type McpDiagnosticState =
  | "ready"
  | "vault_locked"
  | "host_disabled"
  | "sidecar_missing"
  | "sidecar_dacl_blocked";

export interface McpDiagnosticDto {
  state: McpDiagnosticState;
  bridge_executable_path: string;
  sidecar_status: string;
  endpoint: string;
  vault_locked: boolean;
  host_enabled: boolean;
  whitelisted_clients: number;
  hint: string;
}

export async function getMcpStatus(): Promise<McpHostStatusDto> {
  if (!hasTauriRuntime()) {
    return { ...previewStatusState, recent_audit: [...previewStatusState.recent_audit] };
  }
  return await invoke<McpHostStatusDto>("vault_mcp_status");
}

export async function diagnoseMcpHost(): Promise<McpDiagnosticDto> {
  if (!hasTauriRuntime()) {
    const enabled = previewStatusState.enabled;
    const locked = previewStatusState.vault_locked;
    const state: McpDiagnosticState = locked
      ? "vault_locked"
      : !enabled
        ? "host_disabled"
        : "ready";
    return {
      state,
      bridge_executable_path: previewStatusState.bridge_executable_path ?? "anchor-mcp-bridge",
      sidecar_status: "sidecar_ready",
      endpoint: "\\\\.\\pipe\\anchor-vault-mcp",
      vault_locked: locked,
      host_enabled: enabled,
      whitelisted_clients: previewClientsState.length,
      hint: state === "ready"
        ? "本地 MCP 命名管道与桥接侧车已全部就绪。"
        : state === "vault_locked"
          ? "金库当前处于锁定状态，请先解锁后再开启宿主。"
          : "MCP 本地宿主尚未开启，开启开关后即可配对。",
    };
  }
  return await invoke<McpDiagnosticDto>("vault_mcp_diagnose");
}

export async function setMcpEnabled(
  request: SetMcpEnabledRequest,
): Promise<McpHostStatusDto> {
  if (!hasTauriRuntime()) {
    previewStatusState = { ...previewStatusState, enabled: request.enabled };
    notifyMcpStatusChanged(previewStatusState);
    return { ...previewStatusState };
  }
  return await invoke<McpHostStatusDto>("vault_mcp_set_enabled", { request });
}

export async function listMcpLeases(): Promise<McpLeaseDto[]> {
  if (!hasTauriRuntime()) {
    return [];
  }
  return await invoke<McpLeaseDto[]>("vault_mcp_list_leases");
}

export async function revokeMcpLease(leaseId: string): Promise<McpHostStatusDto> {
  if (!hasTauriRuntime()) {
    return { ...previewStatusState };
  }
  return await invoke<McpHostStatusDto>("vault_mcp_revoke_lease", {
    lease_id: leaseId,
  });
}

export async function revokeAllMcpLeases(): Promise<RevokeMcpLeasesResponse> {
  if (!hasTauriRuntime()) {
    previewStatusState = {
      ...previewStatusState,
      active_blind_handles_count: 0,
      active_leases_count: 0,
      active_register_sessions_count: 0,
      pending_auth_count: 0,
    };
    notifyMcpStatusChanged(previewStatusState);
    return {
      revoked_leases_count: 0,
      revoked_register_sessions_count: 0,
      killed_children_count: 0,
    };
  }
  return await invoke<RevokeMcpLeasesResponse>("vault_mcp_revoke_all_leases");
}

export async function manageMcpWhitelist(
  request: ManageMcpWhitelistRequest,
): Promise<ManageMcpWhitelistResponse> {
  if (!hasTauriRuntime()) {
    if (request.action === "add" && request.client_id && request.client_name) {
      const cid = request.client_id.trim();
      const cname = request.client_name.trim();
      previewClientsState = [
        ...previewClientsState.filter((c) => c.client_id !== cid),
        {
          client_id: cid,
          client_name: cname,
          token_fingerprint: "preview-sha256-0000",
          added_at_ms: Date.now(),
          profile: request.profile ?? "readonly_audit",
        },
      ];
      previewStatusState = {
        ...previewStatusState,
        whitelisted_clients_count: previewClientsState.length,
      };
      notifyMcpStatusChanged(previewStatusState);
      return {
        clients: [...previewClientsState],
        issued_handshake_token: `av_preview_${cid}_once`,
      };
    }
    if (request.action === "remove" && request.client_id) {
      previewClientsState = previewClientsState.filter(
        (c) => c.client_id !== request.client_id,
      );
      previewStatusState = {
        ...previewStatusState,
        whitelisted_clients_count: previewClientsState.length,
      };
      notifyMcpStatusChanged(previewStatusState);
    }
    return { clients: [...previewClientsState] };
  }
  return await invoke<ManageMcpWhitelistResponse>("vault_mcp_manage_whitelist", { request });
}

export async function listMcpPendingAuth(): Promise<McpPendingAuthDto[]> {
  if (!hasTauriRuntime()) {
    return getMcpTransientSnapshot().authRequests.map((r) => ({
      request_id: r.request_id,
      client_id: "preview-client",
      client_name: r.client_name,
      entity_id: "preview-entity",
      target_entity_label: r.target_entity_label,
      secret_kind: "ssh_key",
      env_var_name: "AV_BLIND_HANDLE",
      allowed_program: "ssh-keygen",
      action_summary: r.action_summary,
      created_at_ms: Math.max(0, r.expires_at_ms - 60_000),
      expires_at_ms: r.expires_at_ms,
    }));
  }
  return await invoke<McpPendingAuthDto[]>("vault_mcp_list_pending_auth");
}

export async function resolveMcpAuth(
  request: ResolveMcpAuthRequest,
): Promise<ResolveMcpAuthResponse> {
  if (!hasTauriRuntime()) {
    const prevSeq = resolveSeq;
    removeMcpAuthRequest(request.request_id);
    if (resolveSeq === prevSeq) {
      resolveSeq += 1;
      emitSnapshot();
    }
    return {
      request_id: request.request_id,
      approved: request.approve,
    };
  }
  const resp = await invoke<ResolveMcpAuthResponse>("vault_mcp_resolve_auth", { request });
  const prevSeq = resolveSeq;
  removeMcpAuthRequest(request.request_id);
  if (resolveSeq === prevSeq) {
    resolveSeq += 1;
    emitSnapshot();
  }
  return resp;
}

export async function execBlindHandle(
  request: ExecBlindHandleRequest,
): Promise<ExecBlindHandleResponse> {
  if (!hasTauriRuntime()) {
    return {
      exit_code: 0,
      stdout: "",
      stderr: "",
      redacted_count: 0,
      timed_out: false,
      executed_at_ms: Date.now(),
    };
  }
  return await invoke<ExecBlindHandleResponse>("vault_mcp_exec_blind_handle", { request });
}

// ---- 内存级实时授权与状态联动总线（纯内存，锁屏即清零） ----

export interface McpTransientSnapshot {
  authRequests: McpAuthRequestedEvent[];
  status: McpHostStatusDto | null;
  clearSeq: number;
  resolveSeq: number;
}

type McpEventListener = (snapshot: McpTransientSnapshot) => void;

const listeners = new Set<McpEventListener>();
let authRequests: McpAuthRequestedEvent[] = [];
let latestStatus: McpHostStatusDto | null = null;
let clearSeq = 0;
let resolveSeq = 0;

function emitSnapshot(): void {
  const snap: McpTransientSnapshot = {
    authRequests: [...authRequests],
    status: latestStatus ? { ...latestStatus, recent_audit: [...latestStatus.recent_audit] } : null,
    clearSeq,
    resolveSeq,
  };
  for (const fn of listeners) {
    fn(snap);
  }
}

export function getMcpTransientSnapshot(): McpTransientSnapshot {
  const now = Date.now();
  authRequests = authRequests.filter((r) => r.expires_at_ms > now);
  return {
    authRequests: [...authRequests],
    status: latestStatus ? { ...latestStatus, recent_audit: [...latestStatus.recent_audit] } : null,
    clearSeq,
    resolveSeq,
  };
}

export function pushMcpAuthRequest(ev: McpAuthRequestedEvent): void {
  if (!ev || !ev.request_id) return;
  const now = Date.now();
  if (typeof ev.expires_at_ms === "number" && ev.expires_at_ms <= now) return;
  authRequests = [
    ev,
    ...authRequests.filter((x) => x.request_id !== ev.request_id && x.expires_at_ms > now),
  ];
  emitSnapshot();
}

export function removeMcpAuthRequest(requestId: string): void {
  if (!requestId) return;
  const next = authRequests.filter((x) => x.request_id !== requestId);
  if (next.length !== authRequests.length) {
    authRequests = next;
    resolveSeq += 1;
    emitSnapshot();
  }
}

export function notifyMcpStatusChanged(status: McpHostStatusDto): void {
  if (!status) return;
  latestStatus = status;
  if (status.vault_locked) {
    authRequests = [];
  }
  emitSnapshot();
}

export function clearMcpTransientState(): void {
  authRequests = [];
  latestStatus = null;
  clearSeq += 1;
  emitSnapshot();
}

export function subscribeMcpEvents(listener: McpEventListener): () => void {
  listeners.add(listener);
  listener(getMcpTransientSnapshot());
  return () => {
    listeners.delete(listener);
  };
}

export function isPrivacyMaskBlockedError(err: unknown): boolean {
  if (!err) return false;
  if (typeof err === "string") return err.includes("PRIVACY_MASK_BLOCKED");
  if (typeof err === "object") {
    const obj = err as { detail?: unknown; message?: unknown; code?: unknown };
    const detail = typeof obj.detail === "string" ? obj.detail : "";
    const msg = typeof obj.message === "string" ? obj.message : "";
    return detail.includes("PRIVACY_MASK_BLOCKED") || msg.includes("PRIVACY_MASK_BLOCKED");
  }
  return false;
}

export function extractMcpErrorMessage(err: unknown, fallback: string): string {
  if (!err) return fallback;
  if (typeof err === "string" && err.trim() !== "") return err.trim();
  if (typeof err === "object") {
    const obj = err as { detail?: unknown; message?: unknown };
    if (typeof obj.detail === "string" && obj.detail.trim() !== "") return obj.detail.trim();
    if (typeof obj.message === "string" && obj.message.trim() !== "") return obj.message.trim();
  }
  return fallback;
}
