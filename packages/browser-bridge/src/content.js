const OTP_RE = /otp|totp|2fa|mfa|passcode|verification|auth.?code/i;
const vis = (el) => {
  const cs = getComputedStyle(el), r = el.getBoundingClientRect();
  return cs.display !== "none" && cs.visibility !== "hidden" && parseFloat(cs.opacity || "1") > 0 && r.width > 0;
};
const findOtp = (pwEl) => {
  const all = [...document.querySelectorAll("input")].filter((e) => e !== pwEl && vis(e) && !e.disabled && !e.readOnly && /^(text|tel|number|password)$/i.test(e.type || "text"));
  const one = all.find((e) => (e.autocomplete || "").toLowerCase() === "one-time-code" || OTP_RE.test(`${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label") || ""}`));
  if (one) return [one];
  const boxes = all.filter((e) => e.maxLength === 1);
  return boxes.length >= 6 ? boxes.slice(0, 6) : [];
};
const hasForm = () => location.protocol === "ht" + "tps:" && top === self && ([...document.querySelectorAll('input[type="password"]')].some(vis) || findOtp(null).length > 0);
function collectProbe(nonce) {
  let hasPw = false, traps = 0;
  for (const el of document.querySelectorAll("input")) {
    const t = (el.getAttribute("type") || "text").toLowerCase();
    if (t === "password") hasPw = true;
    if (t === "password" || t === "email" || (el.name && (el.name.includes("pass") || el.name.includes("user")))) {
      const cs = getComputedStyle(el), r = el.getBoundingClientRect();
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity || "1") === 0 || (!r.width && !r.height)) traps++;
    }
  }
  return { actual_url: location.href, actual_host: location.hostname, is_https: location.protocol === "ht" + "tps:", is_top_frame: top === self, has_password_field: hasPw, has_hidden_trap_fields: traps > 0, page_nonce: nonce || crypto.randomUUID(), captured_at_ms: Date.now() };
}
function injectCredentials(u, p, t) {
  const setVal = (el, v) => {
    if (!el || typeof v !== "string") return false;
    const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    d?.set ? d.set.call(el, v) : (el.value = v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  const pw = [...document.querySelectorAll('input[type="password"]')].filter(vis);
  const us = [...document.querySelectorAll('input[type="email"],input[type="text"],input[name*="user"],input[name*="login"],input[autocomplete="username"]')].filter(vis);
  const filledUser = u && us.length ? setVal(us[0], u) : false;
  const pwEl = p && pw.length ? pw[0] : null;
  const filledPass = pwEl ? setVal(pwEl, p) : false;
  let filledTotp = false;
  if (t) {
    const tg = findOtp(pwEl);
    if (tg.length === 1) filledTotp = setVal(tg[0], t);
    else if (tg.length >= 6) for (let i = 0; i < Math.min(6, t.length); i++) filledTotp = setVal(tg[i], t[i]) || filledTotp;
  }
  return { filledUser, filledPass, filledTotp };
}
if (hasForm()) chrome.runtime.sendMessage({ type: "bridge:content_probe", probe: collectProbe() });
chrome.runtime.onMessage.addListener((m, _s, sendResponse) => {
  if (m?.type === "bridge:collect_probe") { sendResponse(hasForm() ? collectProbe(m.nonce) : null); return false; }
  if (m?.type === "bridge:inject_fill") {
    const r = injectCredentials(m.username || "", m.password || "", m.totp_code || "");
    m.username = ""; m.password = ""; m.totp_code = "";
    sendResponse(r);
  }
  return false;
});
