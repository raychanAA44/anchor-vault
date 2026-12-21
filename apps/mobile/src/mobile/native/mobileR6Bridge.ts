/**
 * Anchor Vault Mobile · R6 轻量能力桥接（Passkey 只读 / Shamir 纸卡 / Travel Mode / SD-JWT 只读查验）
 *
 * 真机（isTauriAndroidRuntime）走 Tauri invoke：Passkey 与 Travel 走 vault_* IPC，
 * Shamir 与 SD-JWT 走 anchor-android 插件并落入 FFI C-ABI v2 内核。
 * 浏览器预览态严格诚实降级：高敏动作不模拟成功，SD-JWT 仅做本地只读拆段预览，
 * 并明确标记 signatureChecked=false 与 hashVerifiedByRust=false，零外网请求。
 */
import { invoke } from "@tauri-apps/api/core";
import type {
  JsonValue,
  PasskeyDto,
  PrivacyDecodeSdJwtResponse,
  ShamirRecoverResponse,
  ShamirShareDto,
  ShamirSplitResponse,
  TravelActivateResponse,
} from "@shared/generated/ipcTypes";
import { isTauriAndroidRuntime, KOTLIN_PLUGIN_METHODS } from "./androidBridge";

export type MobileR6Mode = "native" | "local_preview" | "local_preview_parse_only";

export const MOBILE_R6_NATIVE_ONLY_HINT = "仅原生客户端可执行 · 浏览器预览不模拟高敏运算";
export const BACKUP_ANCHOR_PATTERN = /^[0-9a-fA-F]{64}$/;

export function isValidBackupAnchor(value: string): boolean {
  return BACKUP_ANCHOR_PATTERN.test(value.trim());
}

export function isValidShamirParams(threshold: number, totalShares: number): boolean {
  return (
    Number.isInteger(threshold) &&
    Number.isInteger(totalShares) &&
    threshold >= 2 &&
    totalShares >= threshold &&
    totalShares <= 16
  );
}

export function passkeyAlgLabel(coseAlg: number): string {
  if (coseAlg === -7) return "ES256";
  if (coseAlg === -8) return "Ed25519";
  return `COSE ${coseAlg}`;
}

export function extractMobileR6Error(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err.trim();
  if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message.trim();
    if (typeof obj.detail === "string" && obj.detail.trim()) return obj.detail.trim();
  }
  return fallback;
}

// ---- 1. Passkey 只读摘要 ----------------------------------------------------

export interface MobilePasskeyListResult {
  mode: Exclude<MobileR6Mode, "local_preview_parse_only">;
  hint: string;
  items: PasskeyDto[];
}

export async function listMobilePasskeys(): Promise<MobilePasskeyListResult> {
  if (!isTauriAndroidRuntime()) {
    return {
      mode: "local_preview",
      hint: "浏览器预览 · 通行密钥仅原生客户端可读取，私钥仅驻加密冷块",
      items: [],
    };
  }
  const items = await invoke<PasskeyDto[]>("vault_passkey_list", { request: {} });
  return { mode: "native", hint: "已从原生加密内核读取通行密钥摘要", items };
}

// ---- 2. Shamir M-of-N 纸卡分片 / 复原 ---------------------------------------

export interface MobileShamirSplitParams {
  secretB64: string;
  threshold: number;
  totalShares: number;
  vaultPrefix: string;
}

export interface MobileShamirSplitResult {
  mode: Exclude<MobileR6Mode, "local_preview_parse_only">;
  hint: string;
  shares: ShamirShareDto[];
}

export async function shamirSplitMobile(
  params: MobileShamirSplitParams,
): Promise<MobileShamirSplitResult> {
  if (!isValidShamirParams(params.threshold, params.totalShares)) {
    throw new Error("门限须满足 2 ≤ 门限 ≤ 总份数 ≤ 16");
  }
  if (!params.secretB64.trim()) throw new Error("请先填写待分片秘密");
  if (!isTauriAndroidRuntime()) {
    return {
      mode: "local_preview",
      hint: "需原生加密内核执行 GF(256) 运算，浏览器预览不模拟密钥重组",
      shares: [],
    };
  }
  const res = await invoke<ShamirSplitResponse>(KOTLIN_PLUGIN_METHODS.SHAMIR_SPLIT, {
    secretB64: params.secretB64.trim(),
    threshold: params.threshold,
    totalShares: params.totalShares,
    vaultPrefix: params.vaultPrefix.trim() || "vault",
  });
  return { mode: "native", hint: "已由原生加密内核生成纸卡分片", shares: res.shares };
}

export interface MobileShamirRecoverResult {
  mode: Exclude<MobileR6Mode, "local_preview_parse_only">;
  hint: string;
  result: ShamirRecoverResponse | null;
}

export async function shamirRecoverMobile(sharesB64: string[]): Promise<MobileShamirRecoverResult> {
  const lines = sharesB64.map((s) => s.trim()).filter(Boolean);
  if (lines.length === 0) throw new Error("请逐行粘贴集齐的纸卡分片");
  if (!isTauriAndroidRuntime()) {
    return {
      mode: "local_preview",
      hint: "需原生加密内核执行 GF(256) 运算，浏览器预览不模拟密钥重组",
      result: null,
    };
  }
  const result = await invoke<ShamirRecoverResponse>(KOTLIN_PLUGIN_METHODS.SHAMIR_RECOVER, {
    sharesB64: lines,
  });
  return { mode: "native", hint: "复原校验已由原生加密内核完成", result };
}

// ---- 3. Travel Mode 行程瘦身 -----------------------------------------------

export interface MobileTravelActivateResult {
  mode: Exclude<MobileR6Mode, "local_preview_parse_only">;
  hint: string;
  result: TravelActivateResponse | null;
}

export async function travelActivateMobile(anchorSha256: string): Promise<MobileTravelActivateResult> {
  const anchor = anchorSha256.trim();
  if (!isValidBackupAnchor(anchor)) {
    throw new Error("备份锚点哈希须为 64 位十六进制");
  }
  if (!isTauriAndroidRuntime()) {
    return {
      mode: "local_preview",
      hint: "仅原生客户端可执行物理清除 · 浏览器预览已阻断行程激活",
      result: null,
    };
  }
  const result = await invoke<TravelActivateResponse>("vault_travel_activate", {
    request: { backup_anchor_sha256: anchor },
  });
  return { mode: "native", hint: "行程模式已激活，非安全组已物理清除", result };
}

// ---- 4. 只读 SD-JWT 披露查验 -----------------------------------------------

export type MobileSdJwtResult = PrivacyDecodeSdJwtResponse & {
  mode: MobileR6Mode;
  signatureChecked: boolean;
  hashVerifiedByRust: boolean;
  hint: string;
};

function b64uToBytes(segment: string): Uint8Array {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function b64uToJsonObject(segment: string, label: string): Record<string, JsonValue> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(b64uToBytes(segment))) as unknown;
  } catch {
    throw new Error(`SD-JWT ${label} 本地解析失败`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`SD-JWT ${label} 必须为 JSON 对象`);
  }
  return parsed as Record<string, JsonValue>;
}

function collectSdDigests(value: JsonValue, out: string[]): void {
  if (Array.isArray(value)) {
    for (const item of value) collectSdDigests(item, out);
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      if (key === "_sd" && Array.isArray(child)) {
        for (const digest of child) {
          if (typeof digest === "string" && !out.includes(digest)) out.push(digest);
        }
        continue;
      }
      if (key === "..." && typeof child === "string" && !out.includes(child)) {
        out.push(child);
        continue;
      }
      collectSdDigests(child, out);
    }
  }
}

function bytesToB64u(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256B64u(text: string): Promise<string> {
  if (!crypto?.subtle) throw new Error("当前环境不支持本地摘要计算，请在安全上下文中打开");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToB64u(new Uint8Array(digest));
}

function parseJwtPair(
  jwt: string,
  label: string,
): { header: Record<string, JsonValue>; payload: Record<string, JsonValue> } {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new Error(`SD-JWT ${label} 必须为三段式令牌`);
  }
  return {
    header: b64uToJsonObject(parts[0], `${label} 头部`),
    payload: b64uToJsonObject(parts[1], `${label} 载荷`),
  };
}

/**
 * 本地只读拆段预览：仅解析 Header / Payload / Disclosure 明文并在本地计算
 * 披露摘要用于结构对照，绝不宣称 Rust 核验或签名通过。
 */
export async function decodeSdJwtLocalPreview(token: string): Promise<MobileSdJwtResult> {
  const trimmed = token.trim();
  if (!trimmed) throw new Error("请先粘贴 SD-JWT 令牌");
  if (trimmed.length > 256 * 1024) throw new Error("SD-JWT 体积超限，已拒绝本地解析");
  const parts = trimmed.split("~");
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  if (parts.length === 0 || !parts[0]) throw new Error("SD-JWT 缺少签发方令牌段");

  const issuer = parseJwtPair(parts[0], "签发方");
  const sdAlgRaw = issuer.payload["_sd_alg"];
  const sdAlg = typeof sdAlgRaw === "string" && sdAlgRaw ? sdAlgRaw.toLowerCase() : "sha-256";
  if (sdAlg !== "sha-256") throw new Error("SD-JWT 仅支持 sha-256 摘要算法");

  let keyBindingJwt: string | null = null;
  let disclosureSegments = parts.slice(1);
  const last = disclosureSegments[disclosureSegments.length - 1];
  if (last && last.split(".").length === 3) {
    keyBindingJwt = last;
    disclosureSegments = disclosureSegments.slice(0, -1);
  }

  const expectedDigests: string[] = [];
  collectSdDigests(issuer.payload as JsonValue, expectedDigests);

  const disclosures: PrivacyDecodeSdJwtResponse["disclosures"] = [];
  const providedDigests: string[] = [];
  for (let index = 0; index < disclosureSegments.length; index += 1) {
    const rawSegment = disclosureSegments[index];
    if (!rawSegment) throw new Error("SD-JWT 披露段不得为空");
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(b64uToBytes(rawSegment))) as unknown;
    } catch {
      throw new Error("SD-JWT 披露段本地解析失败");
    }
    if (!Array.isArray(parsed) || (parsed.length !== 2 && parsed.length !== 3)) {
      throw new Error("SD-JWT 披露段必须为二至三项数组");
    }
    const salt = parsed[0];
    if (typeof salt !== "string") throw new Error("SD-JWT 披露盐值必须为字符串");
    const hasName = parsed.length === 3;
    const claimName = hasName && typeof parsed[1] === "string" ? parsed[1] : undefined;
    if (hasName && !claimName) throw new Error("SD-JWT 披露声明名必须为字符串");
    const digest = await sha256B64u(rawSegment);
    if (!providedDigests.includes(digest)) providedDigests.push(digest);
    disclosures.push({
      index,
      digest_b64u: digest,
      matched: expectedDigests.includes(digest),
      salt,
      claim_name: claimName,
      claim_value: (hasName ? parsed[2] : parsed[1]) as JsonValue,
    });
  }

  const unmatchedDigests = expectedDigests.filter((d) => !providedDigests.includes(d));
  const matchedCount = disclosures.filter((d) => d.matched).length;
  const kb = keyBindingJwt ? parseJwtPair(keyBindingJwt, "绑定") : null;

  return {
    issuer_header: issuer.header as JsonValue,
    issuer_payload: issuer.payload as JsonValue,
    disclosures,
    expected_digests: expectedDigests,
    unmatched_digests: unmatchedDigests,
    matched_disclosure_count: matchedCount,
    unmatched_disclosure_count: disclosures.length - matchedCount,
    all_disclosures_matched: matchedCount === disclosures.length,
    all_digests_matched: unmatchedDigests.length === 0,
    key_binding_present: kb !== null,
    key_binding_header: kb ? (kb.header as JsonValue) : undefined,
    key_binding_payload: kb ? (kb.payload as JsonValue) : undefined,
    sd_alg: sdAlg,
    signature_checked: false,
    mode: "local_preview_parse_only",
    signatureChecked: false,
    hashVerifiedByRust: false,
    hint: "仅本地预览解析 · 签名未核验 · 哈希未经 Rust 核验",
  };
}

export async function decodeSdJwtMobile(token: string): Promise<MobileSdJwtResult> {
  if (!token.trim()) throw new Error("请先粘贴 SD-JWT 令牌");
  if (!isTauriAndroidRuntime()) return decodeSdJwtLocalPreview(token);
  const res = await invoke<PrivacyDecodeSdJwtResponse>(KOTLIN_PLUGIN_METHODS.SD_JWT_DECODE, {
    token: token.trim(),
  });
  return {
    ...res,
    mode: "native",
    signatureChecked: res.signature_checked,
    hashVerifiedByRust: true,
    hint: "已由 Rust 内核完成披露哈希核验 · 签名仍未核验",
  };
}
