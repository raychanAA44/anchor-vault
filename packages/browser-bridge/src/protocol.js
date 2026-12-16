export const NATIVE_HOST_NAME = "local.anchor_vault.bridge";
export const NATIVE_PROTOCOL_VERSION = 1;
export const MAX_NATIVE_FRAME_BYTES = 65536;

export const ALLOWED_OPS = new Set([
  "ping",
  "status_probe",
  "wake_desktop",
  "query_domain",
  "request_fill",
  "page_probe",
  "poll_autofill",
]);

const MULTI_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "co.jp", "ne.jp", "or.jp",
  "com.au", "net.au", "org.au",
  "com.hk", "com.tw", "com.sg", "co.kr", "com.br",
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function extractEtld1(host) {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const last2 = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_SUFFIXES.has(last2) && labels.length >= 3) {
    return `${labels[labels.length - 3]}.${last2}`;
  }
  return last2;
}

export function extractDomainInfo(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (!host || host.length > 253 || !host.includes(".")) return null;
  if (host.startsWith("[") || /^[0-9.]+$/.test(host)) return null;

  for (const label of host.split(".")) {
    if (
      !label ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return null;
    }
  }

  return {
    host,
    etld1: extractEtld1(host),
  };
}

export function encodeNativeFrame(message) {
  if (!message || typeof message !== "object" || Array.isArray(message)) {
    throw new RangeError("Native Messaging payload must be a JSON object");
  }
  const payload = textEncoder.encode(JSON.stringify(message));
  if (payload.byteLength === 0 || payload.byteLength > MAX_NATIVE_FRAME_BYTES) {
    throw new RangeError(
      `Native Messaging frame exceeds ${MAX_NATIVE_FRAME_BYTES} bytes (got ${payload.byteLength})`,
    );
  }
  const frame = new Uint8Array(4 + payload.byteLength);
  new DataView(frame.buffer).setUint32(0, payload.byteLength, true);
  frame.set(payload, 4);
  return frame;
}

export function decodeNativeFrame(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.byteLength < 5) {
    throw new RangeError("Native Messaging frame too short");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const declared = view.getUint32(0, true);
  if (declared === 0 || declared > MAX_NATIVE_FRAME_BYTES) {
    throw new RangeError(
      `Native Messaging frame length out of bounds: ${declared} (max ${MAX_NATIVE_FRAME_BYTES})`,
    );
  }
  if (bytes.byteLength !== 4 + declared) {
    throw new RangeError(
      `Native Messaging frame length mismatch: declared ${declared}, actual ${bytes.byteLength - 4}`,
    );
  }
  const jsonText = textDecoder.decode(bytes.subarray(4));
  const parsed = JSON.parse(jsonText);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new TypeError("Native Messaging payload must decode to an object");
  }
  return parsed;
}

export function buildPingRequest() {
  return { op: "ping", version: NATIVE_PROTOCOL_VERSION };
}

export function buildStatusProbeRequest() {
  return { op: "status_probe", version: NATIVE_PROTOCOL_VERSION };
}

export function buildWakeDesktopRequest(reason = "browser_extension") {
  return { op: "wake_desktop", version: NATIVE_PROTOCOL_VERSION, reason };
}

export function buildQueryDomainRequest(rawDomainOrUrl) {
  const host = normalizeHostInput(rawDomainOrUrl);
  if (!host) {
    throw new RangeError("Invalid domain for query_domain");
  }
  return { op: "query_domain", version: NATIVE_PROTOCOL_VERSION, domain: host };
}

export function buildRequestFillRequest(entityId, rawDomainOrUrl) {
  if (typeof entityId !== "string" || !entityId.trim()) {
    throw new RangeError("entity_id is required for request_fill");
  }
  const host = normalizeHostInput(rawDomainOrUrl);
  if (!host) {
    throw new RangeError("Invalid domain for request_fill");
  }
  return {
    op: "request_fill",
    version: NATIVE_PROTOCOL_VERSION,
    entity_id: entityId.trim(),
    domain: host,
  };
}

export function buildPageProbeRequest(probe) {
  const url = probe?.actual_url || probe?.url || "";
  const info = extractDomainInfo(url);
  return {
    op: "page_probe",
    version: NATIVE_PROTOCOL_VERSION,
    page_nonce: probe?.page_nonce || "",
    actual_url: url,
    actual_host: probe?.actual_host || info?.host || "",
    is_https: Boolean(probe?.is_https ?? url.startsWith("ht" + "tps://")),
    is_top_frame: Boolean(probe?.is_top_frame),
    has_hidden_trap_fields: Boolean(
      probe?.has_hidden_trap_fields ?? Number(probe?.hidden_trap_fields || 0) > 0,
    ),
  };
}

export function buildPollAutofillRequest(rawDomainOrUrl, waitMs = 0) {
  const host = normalizeHostInput(rawDomainOrUrl);
  if (!host) {
    throw new RangeError("Invalid domain for poll_autofill");
  }
  const req = { op: "poll_autofill", version: NATIVE_PROTOCOL_VERSION, domain: host };
  if (typeof waitMs === "number" && waitMs > 0) {
    req.wait_ms = Math.min(Math.floor(waitMs), 25000);
  }
  return req;
}

function normalizeHostInput(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.includes("://")) {
    return extractDomainInfo(trimmed)?.host ?? null;
  }
  const lower = trimmed.replace(/\.+$/, "").toLowerCase();
  if (!lower || lower.length > 253 || !lower.includes(".") || /^[0-9.]+$/.test(lower)) {
    return null;
  }
  for (const label of lower.split(".")) {
    if (!label || label.length > 63 || !/^[a-z0-9-]+$/.test(label) || label.startsWith("-") || label.endsWith("-")) {
      return null;
    }
  }
  return lower;
}

export function validateRequest(msg) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return { valid: false, reason: "payload_not_object" };
  }
  if (!ALLOWED_OPS.has(msg.op)) {
    return { valid: false, reason: "op_not_allowed" };
  }
  if (msg.version !== NATIVE_PROTOCOL_VERSION) {
    return { valid: false, reason: "unsupported_version" };
  }
  if (msg.op === "query_domain" || msg.op === "poll_autofill") {
    return normalizeHostInput(msg.domain)
      ? { valid: true }
      : { valid: false, reason: "invalid_domain" };
  }
  if (msg.op === "request_fill") {
    if (typeof msg.entity_id !== "string" || !msg.entity_id.trim()) {
      return { valid: false, reason: "missing_entity_id" };
    }
    return normalizeHostInput(msg.domain)
      ? { valid: true }
      : { valid: false, reason: "invalid_domain" };
  }
  if (msg.op === "page_probe") {
    const nonce = msg.page_nonce ?? msg.probe?.page_nonce;
    if (typeof nonce !== "string" || !nonce.trim()) {
      return { valid: false, reason: "missing_page_probe" };
    }
    return { valid: true };
  }
  return { valid: true };
}

export function validateResponse(msg) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return { valid: false, reason: "response_not_object" };
  }
  if (typeof msg.ok !== "boolean") {
    return { valid: false, reason: "missing_ok_boolean" };
  }
  if (!msg.ok) {
    if (!msg.error || typeof msg.error.code !== "string") {
      return { valid: false, reason: "missing_error_code" };
    }
    return { valid: true };
  }
  if (msg.op === "query_domain" && !Array.isArray(msg.items)) {
    return { valid: false, reason: "missing_items_array" };
  }
  if (msg.op === "request_fill" && (!msg.fill || typeof msg.fill.entity_id !== "string")) {
    return { valid: false, reason: "missing_fill_payload" };
  }
  return { valid: true };
}
