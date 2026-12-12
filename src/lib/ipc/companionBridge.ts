/**
 * Anchor Vault Wave R4-1 · 伴生协议宿主（OS SSH Agent）与脱敏诊断包 IPC 桥接层
 *
 * 铁律：
 * - 零外网请求与零浏览器持久化写入，仅经 Tauri 原生 invoke 通信；
 * - 独立于 vaultStore.svelte.ts，避免核心 Store 膨胀；
 * - 浏览器预览态提供无副作用离线降级回执，桌面 Tauri 态直走原生 invoke。
 */

import { invoke } from "@tauri-apps/api/core";
import type {
  ExportDiagnosticBundleRequest,
  ExportDiagnosticBundleResponse,
  SetSshAgentEnabledRequest,
  SshAgentStatusDto,
} from "../types";

export function isTauriCompanionBridgeAvailable(): boolean {
  if (typeof window === "undefined") return false;
  return "__TAURI_INTERNALS__" in window || "__TAURI__" in window;
}

export function extractCompanionIpcError(err: unknown, fallback: string): string {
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

let previewSshAgentEnabled = false;

export async function getSshAgentStatus(vaultLocked = false): Promise<SshAgentStatusDto> {
  if (!isTauriCompanionBridgeAvailable()) {
    if (vaultLocked) previewSshAgentEnabled = false;
    return {
      enabled: previewSshAgentEnabled && !vaultLocked,
      endpoint: "\\\\.\\pipe\\anchor-vault-ssh-agent",
      transport: "windows_named_pipe",
      vault_locked: vaultLocked,
      active_connections: 0,
    };
  }
  return invoke<SshAgentStatusDto>("vault_ssh_agent_status");
}

export async function setSshAgentEnabled(
  request: SetSshAgentEnabledRequest,
  vaultLocked = false,
): Promise<SshAgentStatusDto> {
  if (!isTauriCompanionBridgeAvailable()) {
    if (request.enabled && vaultLocked) {
      throw new Error("金库已锁定，禁止启用本地 OS SSH Agent 服务");
    }
    previewSshAgentEnabled = request.enabled && !vaultLocked;
    return getSshAgentStatus(vaultLocked);
  }
  return invoke<SshAgentStatusDto>("vault_ssh_agent_set_enabled", { request });
}

export async function exportDiagnosticBundle(
  request: ExportDiagnosticBundleRequest = {},
): Promise<ExportDiagnosticBundleResponse> {
  if (!isTauriCompanionBridgeAvailable()) {
    const now = Date.now();
    const outPath = request.output_path?.trim()
      ? request.output_path.trim()
      : `anchor_vault_diag_${now}.json`;
    return {
      output_path: outPath,
      size_bytes: 512,
      redacted_items_count: 1,
      zero_secret_verified: true,
      exported_at_ms: now,
      schema_version: 7,
      entity_count: 0,
    };
  }
  return invoke<ExportDiagnosticBundleResponse>("vault_export_diagnostic_bundle", { request });
}
