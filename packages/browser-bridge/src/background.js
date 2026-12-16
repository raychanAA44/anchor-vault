import {
  NATIVE_HOST_NAME,
  buildPageProbeRequest,
  buildPingRequest,
  buildPollAutofillRequest,
  buildQueryDomainRequest,
  buildRequestFillRequest,
  buildStatusProbeRequest,
  buildWakeDesktopRequest,
  encodeNativeFrame,
  extractDomainInfo,
  validateRequest,
  validateResponse,
} from "./protocol.js";

let port = null, seq = 1, offline = false, watch = null;
const pending = new Map();
const dropPort = () => { if (port) { try { port.disconnect(); } catch {} port = null; } };
const stopWatch = () => { if (watch) { watch.on = false; watch = null; } };
const failAll = (code, message) => { for (const [, e] of pending) { clearTimeout(e.t); e.r({ ok: false, error: { code, message } }); } pending.clear(); };
function getPort() {
  if (port) return port;
  const p = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  p.onMessage.addListener((res) => {
    const id = res?.req_id ? String(res.req_id) : null;
    if (res?.status === "desktop_offline") { offline = true; stopWatch(); } else if (res?.ok) offline = false;
    if (id && pending.has(id)) {
      const e = pending.get(id); pending.delete(id); clearTimeout(e.t);
      const rc = validateResponse(res);
      e.r(rc.valid ? res : { ok: false, error: { code: "validation_failed", message: rc.reason } });
    }
  });
  p.onDisconnect.addListener(() => {
    const msg = chrome.runtime.lastError?.message || "Native host disconnected";
    port = null; offline = true; stopWatch(); failAll("storage", msg);
  });
  return (port = p);
}
function sendNative(payload, ms = 8000) {
  const ck = validateRequest(payload);
  if (!ck.valid) return Promise.resolve({ ok: false, error: { code: "invalid_argument", message: ck.reason } });
  try { encodeNativeFrame(payload); } catch (e) { return Promise.resolve({ ok: false, error: { code: "validation_failed", message: String(e.message || e) } }); }
  return new Promise((r) => {
    let p;
    try { p = getPort(); } catch (e) { offline = true; return r({ ok: false, error: { code: "storage", message: String(e?.message || e || "Host unavailable") } }); }
    const id = String(seq++), t = setTimeout(() => { if (pending.delete(id)) r({ ok: false, error: { code: "timeout", message: "Timeout" } }); }, ms);
    pending.set(id, { r, t });
    try { p.postMessage({ ...payload, req_id: id }); } catch (e) {
      pending.delete(id); clearTimeout(t); dropPort(); offline = true;
      r({ ok: false, error: { code: "storage", message: String(e?.message || e || "Post failed") } });
    }
  });
}
async function deliver(tabId, u, p, t) {
  const m = { type: "bridge:inject_fill", username: u, password: p, totp_code: t };
  try { return await chrome.tabs.sendMessage(tabId, m); } catch {
    if (chrome.scripting?.executeScript) {
      try { await chrome.scripting.executeScript({ target: { tabId }, files: ["src/content.js"] }); return await chrome.tabs.sendMessage(tabId, m); } catch { return null; }
    }
    return null;
  } finally { m.username = ""; m.password = ""; m.totp_code = ""; }
}
async function queryActiveTab() {
  const pr = await sendNative(buildStatusProbeRequest());
  const tab = (await chrome.tabs.query({ active: true, currentWindow: true }))?.[0];
  const info = extractDomainInfo(tab?.url || "");
  if (!pr.ok) return { ok: false, status: "desktop_offline", domain: info?.host || null, etld1: info?.etld1 || null, error: pr.error };
  if (pr.status !== "ready") return { ok: true, status: pr.status, locked: pr.locked, masking_mode: pr.masking_mode, message: pr.message, domain: info?.host || null, etld1: info?.etld1 || null, items: [] };
  if (!info) return { ok: true, status: "ready", domain: null, items: [], unsupported_tab: true };
  if (tab?.id) await pushTab(tab);
  return { ...(await sendNative(buildQueryDomainRequest(info.host))), status: "ready", domain: info.host, etld1: info.etld1 };
}
async function execFill(entityId, domain) {
  const res = await sendNative(buildRequestFillRequest(entityId, domain));
  if (!res.ok || !res.fill) return res;
  const tab = (await chrome.tabs.query({ active: true, currentWindow: true }))?.[0];
  let u = res.fill.username || "", p = res.fill.password || "", t = res.fill.totp_code || "";
  const r = tab?.id ? await deliver(tab.id, u, p, t) : null;
  const injected = Boolean(r?.filledPass || r?.filledUser || r?.filledTotp);
  u = ""; p = ""; const totp = t || null; t = ""; res.fill.username = ""; res.fill.password = "";
  return { ok: true, op: "request_fill", injected, fill: { entity_id: res.fill.entity_id, domain: res.fill.domain, totp_code: totp } };
}
async function deliverAutofill(tabId, af) {
  let u = af.username || "", p = af.password || "", t = af.totp_code || "";
  await deliver(tabId, u, p, t);
  u = ""; p = ""; t = ""; af.username = ""; af.password = ""; af.totp_code = "";
}
async function startWatch(tabId, domain) {
  if (!tabId || !domain || offline || (watch?.tabId === tabId && watch?.domain === domain && watch.on)) return;
  stopWatch();
  const w = { tabId, domain, on: true }; watch = w;
  while (w.on && !offline) {
    const resp = await sendNative(buildPollAutofillRequest(domain, 25000), 28000);
    if (!w.on) break;
    if (resp.ok && resp.autofill) { await deliverAutofill(tabId, resp.autofill); continue; }
    if (!resp.ok || resp.locked || resp.status === "desktop_offline") { w.on = false; if (watch === w) watch = null; break; }
  }
}
async function pushTab(tab) {
  const t = tab || (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))?.[0];
  const url = t?.url || "", info = extractDomainInfo(url);
  if (!t?.id || !url.startsWith("ht" + "tps://") || !info) { stopWatch(); return; }
  if (offline) return;
  try {
    const probe = await chrome.tabs.sendMessage(t.id, { type: "bridge:collect_probe", nonce: crypto.randomUUID() });
    if (probe?.actual_url) {
      const r = await sendNative(buildPageProbeRequest(probe));
      if (r.ok && r.autofill) await deliverAutofill(t.id, r.autofill);
      if (r.ok && !r.locked && r.status !== "desktop_offline") startWatch(t.id, info.host);
    } else stopWatch();
  } catch { stopWatch(); }
}
chrome.tabs.onActivated.addListener(async ({ tabId }) => { try { await pushTab(await chrome.tabs.get(tabId)); } catch { stopWatch(); } });
chrome.tabs.onUpdated.addListener((_id, info, tab) => { if (info.status === "complete" && tab?.active) pushTab(tab); });
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return false;
  if (msg.type === "bridge:content_probe" && msg.probe) {
    offline = false;
    sendNative(buildPageProbeRequest(msg.probe)).then(async (r) => {
      const tid = sender?.tab?.id, info = extractDomainInfo(msg.probe.actual_url || "");
      if (r.ok && r.autofill && tid) await deliverAutofill(tid, r.autofill);
      if (r.ok && !r.locked && r.status !== "desktop_offline" && tid && info) startWatch(tid, info.host);
      sendResponse(r);
    });
    return true;
  }
  if (msg.type === "bridge:ping") { offline = false; sendNative(buildPingRequest()).then(sendResponse); return true; }
  if (msg.type === "bridge:status_probe") { offline = false; sendNative(buildStatusProbeRequest()).then(sendResponse); return true; }
  if (msg.type === "bridge:wake_desktop") { offline = false; sendNative(buildWakeDesktopRequest(msg.reason || "browser_popup")).then(sendResponse); return true; }
  if (msg.type === "bridge:query_active_tab") { offline = false; queryActiveTab().then(sendResponse); return true; }
  if (msg.type === "bridge:poll_autofill") {
    sendNative(buildPollAutofillRequest(msg.domain)).then(async (r) => {
      if (r.ok && r.autofill) {
        const tid = (await chrome.tabs.query({ active: true, currentWindow: true }))?.[0]?.id;
        if (tid) await deliverAutofill(tid, r.autofill);
      }
      sendResponse(r);
    });
    return true;
  }
  if (msg.type === "bridge:request_fill") { execFill(msg.entityId, msg.domain).then(sendResponse); return true; }
  sendResponse({ ok: false, error: { code: "forbidden", message: "Unsupported bridge action" } });
  return false;
});
