/**
 * Anchor Vault Wave R6 · 桌面端 19 条能力 IPC 强类型桥接（纯前端消费层）
 *
 * 单一事实源：类型全部直连 `src/lib/generated/ipcTypes`（Rust 单源生成），本文件不得另造 DTO。
 * 预览态（无 Tauri 运行时）一律抛温和提示，绝不伪造成功结果。
 */

import { invoke } from "@tauri-apps/api/core";
import { hasTauriRuntime } from "../stores/vaultStore.svelte";
import type {
  CxfExportRequest,
  CxfExportResponse,
  CxfImportRequest,
  CxfImportResponse,
  LedgerParseStatementRequest,
  LedgerParseStatementResponse,
  PasskeyCreateRequest,
  PasskeyDeleteRequest,
  PasskeyDeleteResponse,
  PasskeyDto,
  PasskeyListRequest,
  PasskeySignAssertionRequest,
  PasskeyAssertionDto,
  PrivacyApplyWatermarkRequest,
  PrivacyApplyWatermarkResponse,
  PrivacyDecodeSdJwtRequest,
  PrivacyDecodeSdJwtResponse,
  PrivacyStripImageMetadataRequest,
  PrivacyStripImageMetadataResponse,
  ShareGroupCreateRequest,
  ShareGroupCreateResponse,
  ShareGroupRotateKeyRequest,
  ShareGroupRotateKeyResponse,
  ShamirRecoverRequest,
  ShamirRecoverResponse,
  ShamirSplitRequest,
  ShamirSplitResponse,
  SpendGuardGetLimitsResponse,
  SpendGuardListBillsRequest,
  SpendGuardListBillsResponse,
  SpendGuardReconcileBillRequest,
  SpendGuardReconcileBillResponse,
  SpendGuardResolveRequest,
  SpendGuardResolveResponse,
  SpendGuardSetLimitsRequest,
  SpendGuardSetLimitsResponse,
  SpendGuardSubmitRequest,
  SpendGuardSubmitResponse,
  TravelActivateRequest,
  TravelActivateResponse,
  TravelSetGroupSafeRequest,
  TravelSetGroupSafeResponse,
} from "../generated/ipcTypes";

export const R6_PREVIEW_HINT = "仅桌面客户端可用 · 预览只读";

export function getR6PreviewHint(zh: boolean): string {
  return zh ? "仅桌面客户端可用 · 预览只读" : "Desktop app required · preview read-only";
}

const CJK_RE = /[\u4e00-\u9fff]/;
const SNAKE_RE = /^[a-z0-9]+(?:_[a-z0-9]+)+$/;

export function localizeBackendMessage(raw: string | null | undefined, zh: boolean, fallback: string): string {
  const clean = (raw ?? "").trim();
  if (!clean) return fallback;
  if (!zh && (CJK_RE.test(clean) || SNAKE_RE.test(clean))) {
    return fallback;
  }
  return clean;
}

function assertDesktop(): void {
  if (!hasTauriRuntime()) throw new Error(R6_PREVIEW_HINT);
}

// Passkey 与 FIDO CXF（6 条）
export async function passkeyCreate(request: PasskeyCreateRequest): Promise<PasskeyDto> {
  assertDesktop();
  return invoke<PasskeyDto>("vault_passkey_create", { request });
}

export async function passkeyList(request: PasskeyListRequest = {}): Promise<PasskeyDto[]> {
  assertDesktop();
  return invoke<PasskeyDto[]>("vault_passkey_list", { request });
}

export async function passkeySignAssertion(
  request: PasskeySignAssertionRequest,
): Promise<PasskeyAssertionDto> {
  assertDesktop();
  return invoke<PasskeyAssertionDto>("vault_passkey_sign_assertion", { request });
}

export async function passkeyDelete(
  request: PasskeyDeleteRequest,
): Promise<PasskeyDeleteResponse> {
  assertDesktop();
  return invoke<PasskeyDeleteResponse>("vault_passkey_delete", { request });
}

export async function cxfExport(request: CxfExportRequest): Promise<CxfExportResponse> {
  assertDesktop();
  return invoke<CxfExportResponse>("vault_cxf_export", { request });
}

export async function cxfImport(request: CxfImportRequest): Promise<CxfImportResponse> {
  assertDesktop();
  return invoke<CxfImportResponse>("vault_cxf_import", { request });
}

// 灾备与共享（6 条）
export async function shamirSplit(request: ShamirSplitRequest): Promise<ShamirSplitResponse> {
  assertDesktop();
  return invoke<ShamirSplitResponse>("vault_shamir_split", { request });
}

export async function shamirRecover(
  request: ShamirRecoverRequest,
): Promise<ShamirRecoverResponse> {
  assertDesktop();
  return invoke<ShamirRecoverResponse>("vault_shamir_recover", { request });
}

export async function travelSetGroupSafe(
  request: TravelSetGroupSafeRequest,
): Promise<TravelSetGroupSafeResponse> {
  assertDesktop();
  return invoke<TravelSetGroupSafeResponse>("vault_travel_set_group_safe", { request });
}

export async function travelActivate(
  request: TravelActivateRequest,
): Promise<TravelActivateResponse> {
  assertDesktop();
  return invoke<TravelActivateResponse>("vault_travel_activate", { request });
}

export async function shareGroupCreate(
  request: ShareGroupCreateRequest,
): Promise<ShareGroupCreateResponse> {
  assertDesktop();
  return invoke<ShareGroupCreateResponse>("vault_share_group_create", { request });
}

export async function shareGroupRotateKey(
  request: ShareGroupRotateKeyRequest,
): Promise<ShareGroupRotateKeyResponse> {
  assertDesktop();
  return invoke<ShareGroupRotateKeyResponse>("vault_share_group_rotate_key", { request });
}

// Agentic Spend Guard 轨 B（4 条）
export async function spendGuardGetLimits(): Promise<SpendGuardGetLimitsResponse> {
  assertDesktop();
  return invoke<SpendGuardGetLimitsResponse>("vault_spend_guard_get_limits");
}

export async function spendGuardSetLimits(
  request: SpendGuardSetLimitsRequest,
): Promise<SpendGuardSetLimitsResponse> {
  assertDesktop();
  return invoke<SpendGuardSetLimitsResponse>("vault_spend_guard_set_limits", { request });
}

export async function spendGuardSubmit(
  request: SpendGuardSubmitRequest,
): Promise<SpendGuardSubmitResponse> {
  assertDesktop();
  return invoke<SpendGuardSubmitResponse>("vault_spend_guard_submit", { request });
}

export async function spendGuardResolve(
  request: SpendGuardResolveRequest,
): Promise<SpendGuardResolveResponse> {
  assertDesktop();
  return invoke<SpendGuardResolveResponse>("vault_spend_guard_resolve", { request });
}

export async function spendGuardListBills(
  request: SpendGuardListBillsRequest,
): Promise<SpendGuardListBillsResponse> {
  assertDesktop();
  return invoke<SpendGuardListBillsResponse>("vault_spend_guard_list_bills", { request });
}

export async function spendGuardReconcileBill(
  request: SpendGuardReconcileBillRequest,
): Promise<SpendGuardReconcileBillResponse> {
  assertDesktop();
  return invoke<SpendGuardReconcileBillResponse>("vault_spend_guard_reconcile_bill", { request });
}

// 本地证件隐私工具箱（3 条）
export async function privacyStripImageMetadata(
  request: PrivacyStripImageMetadataRequest,
): Promise<PrivacyStripImageMetadataResponse> {
  assertDesktop();
  return invoke<PrivacyStripImageMetadataResponse>("vault_privacy_strip_image_metadata", {
    request,
  });
}

export async function privacyApplyWatermark(
  request: PrivacyApplyWatermarkRequest,
): Promise<PrivacyApplyWatermarkResponse> {
  assertDesktop();
  return invoke<PrivacyApplyWatermarkResponse>("vault_privacy_apply_watermark", { request });
}

/** WO-V26-04 · 原始 PNG/BMP 字节流直出（tauri::ipc::Response，零 Base64 膨胀）。 */
export async function privacyApplyWatermarkBin(
  request: PrivacyApplyWatermarkRequest,
): Promise<Uint8Array> {
  assertDesktop();
  const raw = await invoke<ArrayBuffer | Uint8Array | number[]>(
    "vault_privacy_apply_watermark_bin",
    { request },
  );
  if (raw instanceof Uint8Array) return raw;
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  if (Array.isArray(raw)) return new Uint8Array(raw);
  return new Uint8Array(raw as ArrayBuffer);
}

/** WO-V26-04 · 纯离线 OFX / QFX / CSV 对账单解析（只读无副作用）。 */
export async function ledgerParseStatement(
  request: LedgerParseStatementRequest,
): Promise<LedgerParseStatementResponse> {
  assertDesktop();
  return invoke<LedgerParseStatementResponse>("vault_ledger_parse_statement", { request });
}

export async function privacyDecodeSdJwt(
  request: PrivacyDecodeSdJwtRequest,
): Promise<PrivacyDecodeSdJwtResponse> {
  assertDesktop();
  return invoke<PrivacyDecodeSdJwtResponse>("vault_privacy_decode_sd_jwt", { request });
}

export function extractR6ErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err.trim();
  if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message.trim();
    if (typeof obj.detail === "string" && obj.detail.trim()) return obj.detail.trim();
  }
  return fallback;
}
