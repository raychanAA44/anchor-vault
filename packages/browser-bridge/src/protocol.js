export const NATIVE_HOST_NAME = "local.anchor_vault.bridge";
export const NATIVE_PROTOCOL_VERSION = 1;
export const MAX_NATIVE_FRAME_BYTES = 65536;
export const ALLOWED_OPS = new Set("ping status_probe wake_desktop query_domain request_fill page_probe poll_autofill".split(" "));
const SCHEME = "ht" + "tps://";
const MULTI = new Set("s3.amazonaws.com co.uk org.uk gov.uk ac.uk com.cn net.cn org.cn gov.cn co.jp ne.jp or.jp com.au net.au org.au com.hk com.tw com.sg co.kr com.br github.io vercel.app netlify.app pages.dev workers.dev herokuapp.com web.app firebaseapp.com azurewebsites.net cloudfront.net".split(" "));
const enc = new TextEncoder(), dec = new TextDecoder("utf-8", { fatal: true });
const ok = () => ({ valid: true }), bad = (reason) => ({ valid: false, reason });
const isObj = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const isHost = (h) => Boolean(h) && h.length <= 253 && h.includes(".") && !h.startsWith("[") && !/^[0-9.]+$/.test(h) && h.split(".").every((l) => l && l.length <= 63 && !l.startsWith("-") && !l.endsWith("-") && /^[a-z0-9-]+$/.test(l));

// S3 虚拟主机端点（含区域、dualstack、s3-<region>、website、.com.cn 及带点桶）一律以完整主机为租户键，
// 不同 bucket/region/alias 不归一为同一站；未知 amazonaws S3 形态 fail-closed 也使用完整主机。
export const extractEtld1 = (h) => {
  const p = h.split(".");
  const root = p.length >= 3 && p[p.length - 3] === "amazonaws" && p[p.length - 2] === "com" && p[p.length - 1] === "cn"
    ? 3
    : p.length >= 2 && p[p.length - 2] === "amazonaws" && p[p.length - 1] === "com" ? 2 : 0;
  if (root && p.slice(0, -root).some((l) => l.startsWith("s3"))) return h;
  for (let n = 3; n >= 2; n--) {
    if (p.length < n) continue;
    const s = p.slice(-n).join(".");
    if (MULTI.has(s)) return p.length === n ? s : p.slice(-(n + 1)).join(".");
  }
  return p.length <= 2 ? h : p.slice(-2).join(".");
};

export function extractDomainInfo(raw) {
  if (typeof raw !== "string") return null;
  const t = raw.trim();
  if (!t || t.length > 2048) return null;
  let u;
  try { u = new URL(t); } catch { return null; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  const host = u.hostname.replace(/\.+$/, "").toLowerCase();
  return isHost(host) ? { host, etld1: extractEtld1(host) } : null;
}

export const httpsSite = (raw) => {
  if (typeof raw !== "string") return null;
  const t = raw.trim();
  if (!t) return null;
  const u = t.includes("://") ? t : SCHEME + t;
  if (!u.toLowerCase().startsWith(SCHEME)) return null;
  const i = extractDomainInfo(u);
  return i ? { ...i, origin: new URL(u).origin } : null;
};

const normHost = (raw) => {
  if (typeof raw !== "string") return null;
  const t = raw.trim();
  if (!t) return null;
  if (t.includes("://")) return extractDomainInfo(t)?.host ?? null;
  const h = t.replace(/\.+$/, "").toLowerCase();
  return isHost(h) ? h : null;
};

export function encodeNativeFrame(m) {
  if (!isObj(m)) throw new RangeError("Payload must be object");
  const p = enc.encode(JSON.stringify(m));
  if (!p.byteLength || p.byteLength > MAX_NATIVE_FRAME_BYTES) throw new RangeError(`Frame exceeds ${MAX_NATIVE_FRAME_BYTES}`);
  const f = new Uint8Array(4 + p.byteLength);
  new DataView(f.buffer).setUint32(0, p.byteLength, true);
  f.set(p, 4);
  return f;
}

export function decodeNativeFrame(input) {
  const b = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (b.byteLength < 5) throw new RangeError("Frame too short");
  const len = new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(0, true);
  if (!len || len > MAX_NATIVE_FRAME_BYTES) throw new RangeError(`Frame out of bounds: ${len}`);
  if (b.byteLength !== 4 + len) throw new RangeError("Frame length mismatch");
  const parsed = JSON.parse(dec.decode(b.subarray(4)));
  if (!isObj(parsed)) throw new TypeError("Payload must be object");
  return parsed;
}

export const buildPingRequest = () => ({ op: "ping", version: NATIVE_PROTOCOL_VERSION });
export const buildStatusProbeRequest = () => ({ op: "status_probe", version: NATIVE_PROTOCOL_VERSION });
export const buildWakeDesktopRequest = (reason = "browser_extension") => ({ op: "wake_desktop", version: NATIVE_PROTOCOL_VERSION, reason });
export const buildQueryDomainRequest = (raw) => {
  const domain = normHost(raw);
  if (!domain) throw new RangeError("Invalid domain");
  return { op: "query_domain", version: NATIVE_PROTOCOL_VERSION, domain };
};
export const buildRequestFillRequest = (id, raw) => {
  if (typeof id !== "string" || !id.trim()) throw new RangeError("entity_id required");
  const domain = normHost(raw);
  if (!domain) throw new RangeError("Invalid domain");
  return { op: "request_fill", version: NATIVE_PROTOCOL_VERSION, entity_id: id.trim(), domain };
};
export const buildPageProbeRequest = (p) => {
  const url = p?.actual_url || p?.url || "";
  return {
    op: "page_probe", version: NATIVE_PROTOCOL_VERSION, page_nonce: p?.page_nonce || "",
    actual_url: url, actual_host: p?.actual_host || extractDomainInfo(url)?.host || "",
    is_https: Boolean(p?.is_https ?? url.toLowerCase().startsWith(SCHEME)),
    is_top_frame: Boolean(p?.is_top_frame),
    has_hidden_trap_fields: Boolean(p?.has_hidden_trap_fields ?? Number(p?.hidden_trap_fields || 0) > 0),
  };
};
export const buildPollAutofillRequest = (raw, waitMs = 0) => {
  const domain = normHost(raw);
  if (!domain) throw new RangeError("Invalid domain");
  const r = { op: "poll_autofill", version: NATIVE_PROTOCOL_VERSION, domain };
  if (typeof waitMs === "number" && waitMs > 0) r.wait_ms = Math.min(Math.floor(waitMs), 25000);
  return r;
};

export function validateRequest(m) {
  if (!isObj(m)) return bad("payload_not_object");
  if (!ALLOWED_OPS.has(m.op)) return bad("op_not_allowed");
  if (m.version !== NATIVE_PROTOCOL_VERSION) return bad("unsupported_version");
  if (m.op === "query_domain" || m.op === "poll_autofill") return normHost(m.domain) ? ok() : bad("invalid_domain");
  if (m.op === "request_fill") return typeof m.entity_id === "string" && m.entity_id.trim() ? (normHost(m.domain) ? ok() : bad("invalid_domain")) : bad("missing_entity_id");
  if (m.op === "page_probe") {
    const n = m.page_nonce ?? m.probe?.page_nonce;
    return typeof n === "string" && n.trim() ? ok() : bad("missing_page_probe");
  }
  return ok();
}

export function validateResponse(m) {
  if (!isObj(m)) return bad("response_not_object");
  if (typeof m.ok !== "boolean") return bad("missing_ok_boolean");
  if (!m.ok) return m.error && typeof m.error.code === "string" ? ok() : bad("missing_error_code");
  if (m.op === "query_domain" && !Array.isArray(m.items)) return bad("missing_items_array");
  if (m.op === "request_fill" && (!m.fill || typeof m.fill.entity_id !== "string" || typeof m.fill.domain !== "string")) return bad("missing_fill_payload");
  return ok();
}
