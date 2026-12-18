const OTP_RE = /otp|totp|2fa|mfa|passcode|verification|auth.?code/i;
const vis = (el) => { const cs = getComputedStyle(el), r = el.getBoundingClientRect(); return cs.display !== "none" && cs.visibility !== "hidden" && parseFloat(cs.opacity || "1") > 0 && r.width > 0; };
const q = (s) => [...document.querySelectorAll(s)];
const findOtp = (pw) => {
  const all = q("input").filter((e) => e !== pw && vis(e) && !e.disabled && !e.readOnly && /^(text|tel|number|password)$/i.test(e.type || "text"));
  const one = all.find((e) => (e.autocomplete || "").toLowerCase() === "one-time-code" || OTP_RE.test(`${e.name} ${e.id} ${e.placeholder} ${e.getAttribute("aria-label") || ""}`));
  if (one) return [one];
  const boxes = all.filter((e) => e.maxLength === 1);
  return boxes.length >= 6 ? boxes.slice(0, 6) : [];
};
const isHttps = () => location.protocol === "ht" + "tps:";
const hasForm = () => isHttps() && top === self && (q('input[type="password"]').some(vis) || findOtp(null).length > 0);

function collectProbe(nonce) {
  let hasPw = false, traps = 0;
  for (const el of q("input")) {
    const t = (el.getAttribute("type") || "text").toLowerCase();
    if (t === "password") hasPw = true;
    if ((t === "password" || t === "email" || /pass|user/.test(el.name || "")) && !vis(el)) traps++;
  }
  return { actual_url: location.href, actual_host: location.hostname, is_https: isHttps(), is_top_frame: top === self, has_password_field: hasPw, has_hidden_trap_fields: traps > 0, page_nonce: nonce || crypto.randomUUID(), captured_at_ms: Date.now() };
}

function inject(u, p, t) {
  const setVal = (el, v) => {
    if (!el || typeof v !== "string") return false;
    const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    d?.set ? d.set.call(el, v) : (el.value = v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  const pw = q('input[type="password"]').filter(vis);
  const us = q('input[type="email"],input[type="text"],input[name*="user"],input[name*="login"],input[autocomplete="username"]').filter(vis);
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

const blocked = () => ({ filledUser: false, filledPass: false, filledTotp: false, blocked: true });
const wipe = (o) => { if (o && typeof o === "object") o.username = o.password = o.totp_code = ""; };

if (hasForm()) chrome.runtime.sendMessage({ type: "bridge:content_probe", probe: collectProbe() });
chrome.runtime.onMessage.addListener((m, s, send) => {
  if (m?.type === "bridge:collect_probe") { send(hasForm() ? collectProbe(m.nonce) : null); return false; }
  if (m?.type === "bridge:inject_fill") {
    // 第一阶段只收无密料的 arm（grant + 目标 Origin）；先做同步 sender/顶层/HTTPS 校验并清空消息字段。
    const origin = typeof m.origin === "string" ? m.origin : "", grant = typeof m.grant === "string" ? m.grant : "";
    const senderOk = s?.id === chrome.runtime.id;
    const ok0 = senderOk && grant && isHttps() && top === self && origin && location.origin === origin;
    m.grant = ""; m.origin = "";
    if (!ok0) { send(blocked()); return false; }
    // 第二阶段异步回问 background：用可信 sender.tab 与当前活动标签 URL 复核；等待期间本上下文不持有任何密料。
    chrome.runtime.sendMessage({ type: "bridge:confirm_fill", grant }, (resp) => {
      let r = blocked();
      const stillOk = senderOk && resp?.ok === true && isHttps() && top === self && location.origin === origin;
      if (stillOk) {
        let u = "", p = "", t = "";
        try {
          u = resp.username || ""; p = resp.password || ""; t = resp.totp_code || "";
          wipe(resp);
          r = inject(u, p, t);
        } finally {
          u = p = t = "";
          wipe(resp);
        }
      } else {
        wipe(resp);
      }
      send(r);
    });
    return true;
  }
  return false;
});
