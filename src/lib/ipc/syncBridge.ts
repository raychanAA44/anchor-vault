/**
 * Anchor Vault Wave R3-3 · 跨端同步通道、局域网扫码配对与移动端 AutoFill 索引 IPC 桥接层
 *
 * 铁律：
 * - 零外网请求与零浏览器持久化写入，仅经 Tauri 原生 invoke 通信；
 * - 独立于 vaultStore.svelte.ts，避免核心 Store 膨胀；
 * - 浏览器预览态提供无副作用离线降级回执，桌面 Tauri 态直走原生 invoke。
 */

import { invoke } from "@tauri-apps/api/core";
import type {
  ConfirmLanPairRequest,
  ExportAutofillIndexRequest,
  ExportAutofillIndexResponse,
  LanPairSessionDto,
  SyncConfigDto,
  SyncPeerDto,
  UpdateSyncConfigRequest,
} from "../types";

export function isTauriSyncBridgeAvailable(): boolean {
  if (typeof window === "undefined") return false;
  return "__TAURI_INTERNALS__" in window || "__TAURI__" in window;
}

export function extractSyncIpcError(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err;
  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    const msg = typeof rec.message === "string" ? rec.message.trim() : "";
    const detail = typeof rec.detail === "string" ? rec.detail.trim() : "";
    if (msg && detail) return `${msg} (${detail})`;
    if (msg) return msg;
    if (detail) return detail;
  }
  return fallback;
}

export function isPrivacyMaskBlockedError(err: unknown): boolean {
  const text = extractSyncIpcError(err, "");
  return text.includes("PRIVACY_MASK_BLOCKED");
}

export async function updateSyncChannelConfig(
  request: UpdateSyncConfigRequest,
): Promise<SyncConfigDto> {
  if (!isTauriSyncBridgeAvailable()) {
    const now = Date.now();
    return {
      enabled: request.enabled ?? false,
      sync_folder_path: request.sync_folder_path,
      device_id: "preview-desktop",
      device_name: request.device_name ?? "Preview Desktop",
      device_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      exclude_mail_messages: request.exclude_mail_messages ?? true,
      last_export_seq: 0,
      last_sync_at_ms: now,
      webdav_enabled: request.webdav_enabled ?? false,
      webdav_endpoint: request.webdav_endpoint,
      webdav_username: request.webdav_username,
      webdav_has_password: Boolean(request.webdav_password) && !request.clear_webdav_password,
      webdav_tls_pinned_sha256: request.webdav_tls_pinned_sha256,
    };
  }
  return invoke<SyncConfigDto>("vault_sync_update_config", { request });
}

export async function createLanPairSession(
  ttlSecs = 180,
): Promise<LanPairSessionDto> {
  if (!isTauriSyncBridgeAvailable()) {
    const now = Date.now();
    const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const fp = "A1B2-C3D4-E5F6-7890";
    return {
      pair_token: token,
      device_id: "preview-desktop",
      device_name: "Preview Desktop",
      public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      public_key_fingerprint: fp,
      pairing_uri: `anchor-pair://v1?t=${token}&d=preview-desktop&fp=${fp}&exp=${now + ttlSecs * 1000}`,
      created_at_ms: now,
      expires_at_ms: now + ttlSecs * 1000,
      ttl_secs: ttlSecs,
    };
  }
  return invoke<LanPairSessionDto>("vault_sync_create_lan_pair_session", {
    ttl_secs: ttlSecs,
  });
}

export async function confirmLanPair(
  request: ConfirmLanPairRequest,
): Promise<SyncPeerDto> {
  if (!isTauriSyncBridgeAvailable()) {
    return {
      device_id: request.peer_device_id.trim(),
      device_name: request.peer_device_name.trim(),
      public_key_b64: request.peer_public_key_b64.trim(),
      trusted: true,
      last_verified_seq: 0,
      fork_quarantined: false,
      pending_count: 0,
      updated_at: Date.now(),
    };
  }
  return invoke<SyncPeerDto>("vault_sync_confirm_lan_pair", { request });
}

export async function exportAutofillIndex(
  request: ExportAutofillIndexRequest = {},
): Promise<ExportAutofillIndexResponse> {
  if (!isTauriSyncBridgeAvailable()) {
    return {
      output_path: request.output_path?.trim() || "mobile/autofill_index.enc",
      vault_id: "preview-vault",
      generation: 1,
      entry_count: 0,
      size_bytes: 128,
      max_bytes: 10 * 1024 * 1024,
      exported_at_ms: Date.now(),
    };
  }
  return invoke<ExportAutofillIndexResponse>("vault_export_autofill_index", {
    request,
  });
}
