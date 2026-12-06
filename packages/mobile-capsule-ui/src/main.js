import { scryptAsync } from '@noble/hashes/scrypt.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/sha1.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { inflateSync } from 'fflate';

var LIMIT = 1048576;
var EXP_AAD = 'anchor-vault-offline-capsule:v1';

var vaultData = null;
var totpTimer = 0;
var theme = 'dark';

function utf8Encode(s) {
  return new TextEncoder().encode(s);
}
function utf8Decode(b) {
  return new TextDecoder().decode(b);
}
function b64ToBytes(b64) {
  var s = String(b64 || '').replace(/\s+/g, '');
  if (s.length % 4 === 2) s += '==';
  else if (s.length % 4 === 3) s += '=';
  var bin = atob(s);
  var out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function wipe(u8) {
  if (u8 && u8.fill) {
    try { u8.fill(0); } catch (e) { /* ignore */ }
  }
}
function tick() {
  return new Promise(function (res) { setTimeout(res, 30); });
}

function base32Decode(s) {
  var alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  var clean = String(s || '').toUpperCase().replace(/[\s\-]/g, '').replace(/=+$/, '');
  var bits = 0;
  var val = 0;
  var out = [];
  for (var i = 0; i < clean.length; i++) {
    var idx = alpha.indexOf(clean.charAt(i));
    if (idx < 0) throw new Error('bad base32 char');
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((val >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function totpCode(secret, t, digits, period) {
  var d = digits || 6;
  var p = period || 30;
  var key = base32Decode(secret);
  var counter = Math.floor(t / p);
  var msg = new Uint8Array(8);
  var c = counter;
  for (var i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  var mac = hmac(sha1, key, msg);
  wipe(key);
  var off = mac[mac.length - 1] & 0x0f;
  var bin = ((mac[off] & 0x7f) << 24) | ((mac[off + 1] & 0xff) << 16) | ((mac[off + 2] & 0xff) << 8) | (mac[off + 3] & 0xff);
  var mod = 1;
  for (var k = 0; k < d; k++) mod *= 10;
  var code = String(bin % mod);
  while (code.length < d) code = '0' + code;
  return code;
}

function inflateLimited(comp) {
  var buf = new Uint8Array(LIMIT + 1);
  var out;
  try {
    out = inflateSync(comp, { out: buf });
  } catch (e) {
    throw new Error('decompress failed');
  }
  if (out.length > LIMIT) throw new Error('decompressed size exceeds 1048576');
  var copy = new Uint8Array(out.length);
  copy.set(out);
  return copy;
}

function setStatus(text, kind) {
  var el = document.getElementById('av-status');
  if (!el) return;
  el.textContent = text;
  if (kind) el.setAttribute('data-kind', kind);
  else el.removeAttribute('data-kind');
}

function el(tag, cls, text) {
  var n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function copyText(value, btn) {
  function done(ok) {
    if (!btn) return;
    var old = btn.getAttribute('data-label') || 'copy';
    btn.textContent = ok ? 'done' : 'fail';
    setTimeout(function () { btn.textContent = old; }, 1200);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(value).then(function () { done(true); }, function () { fallback(); });
  } else {
    fallback();
  }
  function fallback() {
    try {
      var ta = document.createElement('textarea');
      ta.value = value;
      ta.setAttribute('aria-label', 'copy buffer');
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      done(!!ok);
    } catch (e) {
      done(false);
    }
  }
}

function matches(item, q) {
  if (!q) return true;
  var s = q.toLowerCase();
  if ((item.title || '').toLowerCase().indexOf(s) >= 0) return true;
  if ((item.subtitle || '').toLowerCase().indexOf(s) >= 0) return true;
  var gs = item.group_names || [];
  for (var i = 0; i < gs.length; i++) {
    if (String(gs[i]).toLowerCase().indexOf(s) >= 0) return true;
  }
  var fs = item.fields || [];
  for (var j = 0; j < fs.length; j++) {
    if (fs[j] && fs[j].secret) continue;
    var v = String((fs[j] && fs[j].value) || '').toLowerCase();
    if (v.indexOf(s) >= 0) return true;
  }
  return false;
}

function renderTotp(box, item) {
  clearNode(box);
  var code = el('div', 'av-totp-code', '');
  var rest = el('div', 'av-totp-rest', '');
  var bar = document.createElement('progress');
  bar.className = 'av-totp-bar';
  box.appendChild(code);
  box.appendChild(rest);
  box.appendChild(bar);
  function paint() {
    try {
      var now = Math.floor(Date.now() / 1000);
      var period = item.totp_period || 30;
      var digits = item.totp_digits || 6;
      var left = period - (now % period);
      code.textContent = totpCode(item.totp_secret, now, digits, period);
      rest.textContent = String(left) + 's';
      bar.setAttribute('max', String(period));
      bar.setAttribute('value', String(left));
    } catch (e) {
      code.textContent = '--';
      rest.textContent = 'totp error';
    }
  }
  paint();
  return paint;
}

var painters = [];

function renderItems(filter) {
  var list = document.getElementById('av-items');
  if (!list) return;
  clearNode(list);
  painters = [];
  if (!vaultData) return;
  var items = vaultData.items || [];
  var shown = 0;
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    if (!matches(it, filter)) continue;
    shown++;
    var card = el('div', 'av-item', null);
    var head = el('div', 'av-item-head', null);
    head.appendChild(el('h3', 'av-item-title', String(it.title || '')));
    head.appendChild(el('span', 'av-kind', String(it.kind || '')));
    card.appendChild(head);
    if (it.subtitle) card.appendChild(el('p', 'av-sub', String(it.subtitle)));
    var gs = it.group_names || [];
    if (gs.length) card.appendChild(el('p', 'av-groups', gs.join(' / ')));
    var fs = it.fields || [];
    for (var j = 0; j < fs.length; j++) {
      var f = fs[j] || {};
      var row = el('div', 'av-field', null);
      row.appendChild(el('span', 'av-field-label', String(f.label || '')));
      var secret = !!f.secret;
      var val = el('span', 'av-field-value', secret ? '••••••' : String(f.value == null ? '' : f.value));
      row.appendChild(val);
      if (secret) {
        (function (vv, ff) {
          var t = el('button', 'av-mini', 'show');
          t.setAttribute('type', 'button');
          t.setAttribute('aria-label', 'toggle secret');
          var open = false;
          t.addEventListener('click', function () {
            open = !open;
            vv.textContent = open ? String(ff.value == null ? '' : ff.value) : '••••••';
            t.textContent = open ? 'hide' : 'show';
          });
          row.appendChild(t);
        })(val, f);
      }
      (function (ff) {
        var cp = el('button', 'av-mini', 'copy');
        cp.setAttribute('type', 'button');
        cp.setAttribute('aria-label', 'copy field');
        cp.setAttribute('data-label', 'copy');
        cp.addEventListener('click', function () {
          copyText(String(ff.value == null ? '' : ff.value), cp);
        });
        row.appendChild(cp);
      })(f);
      card.appendChild(row);
    }
    if (it.totp_secret) {
      var tb = el('div', 'av-totp', null);
      card.appendChild(tb);
      var p = renderTotp(tb, it);
      painters.push(p);
    }
    list.appendChild(card);
  }
  var c = document.getElementById('av-count');
  if (c) c.textContent = String(shown) + ' / ' + String(items.length);
}

function startTotpLoop() {
  stopTotpLoop();
  totpTimer = setInterval(function () {
    for (var i = 0; i < painters.length; i++) {
      try { painters[i](); } catch (e) { /* ignore */ }
    }
  }, 1000);
}
function stopTotpLoop() {
  if (totpTimer) {
    clearInterval(totpTimer);
    totpTimer = 0;
  }
}

function showVault(data) {
  vaultData = data;
  var lv = document.getElementById('av-lock-view');
  var vv = document.getElementById('av-vault-view');
  if (lv) lv.hidden = true;
  if (vv) vv.hidden = false;
  var t = document.getElementById('av-title');
  if (t) t.textContent = String(data.vault_label || 'Anchor Vault');
  var s = document.getElementById('av-search');
  var q = s ? s.value : '';
  renderItems(q);
  startTotpLoop();
  setStatus('unlocked', 'ok');
}

function lockAndWipe() {
  stopTotpLoop();
  painters = [];
  vaultData = null;
  var list = document.getElementById('av-items');
  if (list) clearNode(list);
  var pw = document.getElementById('av-passphrase');
  if (pw) pw.value = '';
  var s = document.getElementById('av-search');
  if (s) s.value = '';
  var t = document.getElementById('av-title');
  if (t) t.textContent = 'Anchor Vault';
  var c = document.getElementById('av-count');
  if (c) c.textContent = '';
  var lv = document.getElementById('av-lock-view');
  var vv = document.getElementById('av-vault-view');
  if (lv) lv.hidden = false;
  if (vv) vv.hidden = true;
  setStatus('locked. memory cleared.', null);
}

function readPayload() {
  var tag = document.getElementById('av-capsule-payload');
  if (!tag) throw new Error('capsule payload tag missing');
  var raw = tag.textContent || '';
  if (!raw || raw.trim().charAt(0) !== '{') throw new Error('capsule payload not injected yet');
  var env = JSON.parse(raw);
  if (env.v !== 1) throw new Error('unsupported envelope v');
  if (env.kdf !== 'scrypt') throw new Error('unsupported kdf');
  if (env.n !== 32768 || env.r !== 8 || env.p !== 1) throw new Error('unsupported scrypt params');
  if (env.aad !== EXP_AAD) throw new Error('bad aad');
  if (!env.salt_b64 || !env.nonce_b64 || !env.ct_b64) throw new Error('envelope fields missing');
  return env;
}

async function doUnlock() {
  var pw = document.getElementById('av-passphrase');
  var pass = pw ? pw.value : '';
  if (!pass) {
    setStatus('please enter passphrase', 'error');
    return;
  }
  var btn = document.getElementById('av-unlock-btn');
  if (btn) btn.disabled = true;
  setStatus('deriving key locally…', null);
  await tick();
  await tick();
  try {
    var env = readPayload();
    var salt = b64ToBytes(env.salt_b64);
    var nonce = b64ToBytes(env.nonce_b64);
    var ct = b64ToBytes(env.ct_b64);
    if (nonce.length !== 24) throw new Error('bad nonce length');
    var key = await scryptAsync(utf8Encode(pass), salt, { N: 32768, r: 8, p: 1, dkLen: 32 });
    var comp = null;
    try {
      var aead = xchacha20poly1305(key, nonce, utf8Encode(env.aad));
      comp = aead.decrypt(ct);
    } catch (e) {
      wipe(key);
      throw new Error('wrong passphrase or tampered data');
    }
    wipe(key);
    wipe(ct);
    var plain = inflateLimited(comp);
    wipe(comp);
    var data = JSON.parse(utf8Decode(plain));
    if (!data || data.v !== 1 || !Array.isArray(data.items)) throw new Error('bad plaintext shape');
    showVault(data);
  } catch (e) {
    setStatus(String((e && e.message) || e), 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function init() {
  document.documentElement.setAttribute('data-theme', theme);
  var unlock = document.getElementById('av-unlock-btn');
  if (unlock) unlock.addEventListener('click', function () { doUnlock(); });
  var pw = document.getElementById('av-passphrase');
  if (pw) pw.addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter') doUnlock();
  });
  var show = document.getElementById('av-show-btn');
  if (show) show.addEventListener('click', function () {
    var p = document.getElementById('av-passphrase');
    if (!p) return;
    var toText = p.type === 'password';
    p.type = toText ? 'text' : 'password';
    show.textContent = toText ? 'hide' : 'show';
  });
  var themeBtn = document.getElementById('av-theme-btn');
  if (themeBtn) themeBtn.addEventListener('click', function () {
    theme = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', theme);
    themeBtn.textContent = theme === 'dark' ? 'light theme' : 'dark theme';
  });
  var lockBtn = document.getElementById('av-lock-btn');
  if (lockBtn) lockBtn.addEventListener('click', function () { lockAndWipe(); });
  var search = document.getElementById('av-search');
  if (search) search.addEventListener('input', function () {
    renderItems(search.value);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
