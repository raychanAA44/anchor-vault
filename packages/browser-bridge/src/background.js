import * as P from "./protocol.js";

let port = null, seq = 1, offline = false, watch = null;
const pending = new Map();
const err = (code, message) => ({ ok: false, error: { code, message } });
const stopW = () => { if (watch) { watch.on = false; watch = null; } };
const dropP = () => { if (port) { try { port.disconnect(); } catch {} port = null; } };
const failAll = (c, m) => { for (const [, e] of pending) { clearTimeout(e.t); e.r(err(c, m)); } pending.clear(); };
const curTab = async (cur = true) => (await chrome.tabs.query(cur ? { active: true, currentWindow: true } : { active: true, lastFocusedWindow: true }))?.[0];

function getPort() {
  if (port) return port;
  const p = chrome.runtime.connectNative(P.NATIVE_HOST_NAME);
  p.onMessage.addListener((res) => {
    const id = res?.req_id ? String(res.req_id) : null;
    if (res?.status === "desktop_offline") { offline = true; stopW(); } else if (res?.ok) offline = false;
    if (id && pending.has(id)) {
      const e = pending.get(id); pending.delete(id); clearTimeout(e.t);
      const rc = P.validateResponse(res); e.r(rc.valid ? res : err("validation_failed", rc.reason));
    }
  });
  p.onDisconnect.addListener(() => { port = null; offline = true; stopW(); failAll("storage", chrome.runtime.lastError?.message || "Disconnected"); });
  return (port = p);
}

function sendN(payload, ms = 8000) {
  const ck = P.validateRequest(payload);
  if (!ck.valid) return Promise.resolve(err("invalid_argument", ck.reason));
  try { P.encodeNativeFrame(payload); } catch (e) { return Promise.resolve(err("validation_failed", String(e.message || e))); }
  return new Promise((r) => {
    let p; try { p = getPort(); } catch (e) { offline = true; return r(err("storage", String(e?.message || e || "Host unavailable"))); }
    const id = String(seq++), t = setTimeout(() => { if (pending.delete(id)) r(err("timeout", "Timeout")); }, ms);
    pending.set(id, { r, t });
    try { p.postMessage({ ...payload, req_id: id }); } catch (e) { pending.delete(id); clearTimeout(t); dropP(); offline = true; r(err("storage", String(e?.message || e || "Post failed"))); }
  });
}

async function deliver(tabId, u, p, t) {
  const m = { type: "bridge:inject_fill", username: u, password: p, totp_code: t };
  try { return await chrome.tabs.sendMessage(tabId, m); } catch {
    if (!chrome.scripting?.executeScript) return null;
    try { await chrome.scripting.executeScript({ target: { tabId }, files: ["src/content.js"] }); return await chrome.tabs.sendMessage(tabId, m); } catch { return null; }
  } finally { m.username = m.password = m.totp_code = ""; }
}
const deliverAf = async (tabId, af) => { await deliver(tabId, af.username || "", af.password || "", af.totp_code || ""); af.username = af.password = af.totp_code = ""; };

async function queryTab() {
  const pr = await sendN(P.buildStatusProbeRequest()), tab = await curTab(true), info = P.extractDomainInfo(tab?.url || "");
  const d = info?.host || null, e = info?.etld1 || null;
  if (!pr.ok) return { ok: false, status: "desktop_offline", domain: d, etld1: e, error: pr.error };
  if (pr.status !== "ready") return { ok: true, status: pr.status, locked: pr.locked, masking_mode: pr.masking_mode, message: pr.message, domain: d, etld1: e, items: [] };
  if (!info) return { ok: true, status: "ready", domain: null, items: [], unsupported_tab: true };
  if (tab?.id) await pushTab(tab);
  return { ...(await sendN(P.buildQueryDomainRequest(d))), status: "ready", domain: d, etld1: e };
}

async function execFill(entityId, domain) {
  const res = await sendN(P.buildRequestFillRequest(entityId, domain));
  if (!res.ok || !res.fill) return res;
  const tab = await curTab(true), totp = res.fill.totp_code || null;
  const r = tab?.id ? await deliver(tab.id, res.fill.username || "", res.fill.password || "", totp || "") : null;
  res.fill.username = res.fill.password = "";
  return { ok: true, op: "request_fill", injected: Boolean(r?.filledPass || r?.filledUser || r?.filledTotp), fill: { entity_id: res.fill.entity_id, domain: res.fill.domain, totp_code: totp } };
}

async function startW(tabId, domain) {
  if (!tabId || !domain || offline || (watch?.tabId === tabId && watch?.domain === domain && watch.on)) return;
  stopW();
  const w = { tabId, domain, on: true }; watch = w;
  while (w.on && !offline) {
    const r = await sendN(P.buildPollAutofillRequest(domain, 25000), 28000);
    if (!w.on) break;
    if (r.ok && r.autofill) { await deliverAf(tabId, r.autofill); continue; }
    if (!r.ok || r.locked || r.status === "desktop_offline") { w.on = false; if (watch === w) watch = null; break; }
  }
}

async function handleProbe(tid, url, probe) {
  const r = await sendN(P.buildPageProbeRequest(probe)), info = P.extractDomainInfo(url);
  if (r.ok && r.autofill && tid) await deliverAf(tid, r.autofill);
  if (r.ok && !r.locked && r.status !== "desktop_offline" && tid && info) startW(tid, info.host);
  return r;
}

async function pushTab(tab) {
  const t = tab || (await curTab(false)), url = t?.url || "", info = P.extractDomainInfo(url);
  if (!t?.id || !url.startsWith("ht" + "tps://") || !info) return stopW();
  if (offline) return;
  try {
    const probe = await chrome.tabs.sendMessage(t.id, { type: "bridge:collect_probe", nonce: crypto.randomUUID() });
    probe?.actual_url ? await handleProbe(t.id, url, probe) : stopW();
  } catch { stopW(); }
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => { try { await pushTab(await chrome.tabs.get(tabId)); } catch { stopW(); } });
chrome.tabs.onUpdated.addListener((_id, info, tab) => { if (info.status === "complete" && tab?.active) pushTab(tab); });
chrome.runtime.onMessage.addListener((msg, sender, send) => {
  if (!msg || typeof msg.type !== "string") return false;
  const go = (p) => (p.then(send), true), t = msg.type;
  if (t === "bridge:content_probe" && msg.probe) return (offline = false), go(handleProbe(sender?.tab?.id, msg.probe.actual_url || "", msg.probe));
  if (t === "bridge:ping") return (offline = false), go(sendN(P.buildPingRequest()));
  if (t === "bridge:status_probe") return (offline = false), go(sendN(P.buildStatusProbeRequest()));
  if (t === "bridge:wake_desktop") return (offline = false), go(sendN(P.buildWakeDesktopRequest(msg.reason || "browser_popup")));
  if (t === "bridge:query_active_tab") return (offline = false), go(queryTab());
  if (t === "bridge:poll_autofill") return go(sendN(P.buildPollAutofillRequest(msg.domain)).then(async (r) => { if (r.ok && r.autofill) { const tid = (await curTab(true))?.id; if (tid) await deliverAf(tid, r.autofill); } return r; }));
  if (t === "bridge:request_fill") return go(execFill(msg.entityId, msg.domain));
  send(err("forbidden", "Unsupported bridge action"));
  return false;
});
