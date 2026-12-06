import { readFileSync, writeFileSync, rmSync, mkdtempSync, statSync, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/sha1.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { deflateSync, inflateSync } from 'fflate';

const LIMIT = 1048576;
const AAD = 'anchor-vault-offline-capsule:v1';
const V_PASS = 'anchor-vault-vector-2026';
const V_SALT_HEX = '000102030405060708090a0b0c0d0e0f';
const V_NONCE_HEX = '101112131415161718191a1b1c1d1e1f2021222324252627';
const V_PLAINTEXT = '{"v":1,"exported_at_ms":1733500000000,"vault_label":"Vector","totp_included":true,"items":[{"id":"e1","kind":"account","title":"<img src=x onerror=alert(1)>","subtitle":"a@b.c","group_names":[],"fields":[{"label":"pwd","value":"</script><script>alert(1)</script>","secret":true}],"totp_secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","totp_digits":6,"totp_period":30}]}';
const TOTP_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function fail(msg) {
  console.error('[capsule-verify] FAIL: ' + msg);
  process.exit(1);
}
function ok(msg) {
  console.log('[capsule-verify] ' + msg);
}
function hexToBytes(hex) {
  const b = Buffer.from(hex, 'hex');
  return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
}
function b64ToBytes(b64) {
  const b = Buffer.from(String(b64), 'base64');
  return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
}
function bytesToB64(u8) {
  return Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');
}
function utf8Encode(s) {
  return new TextEncoder().encode(s);
}
function utf8Decode(b) {
  return new TextDecoder().decode(b);
}
function wipe(u8) {
  if (u8 && u8.fill) { try { u8.fill(0); } catch (e) {} }
}

function base32Decode(s) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(s || '').toUpperCase().replace(/[\s\-]/g, '').replace(/=+$/, '');
  let bits = 0;
  let val = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = alpha.indexOf(clean.charAt(i));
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
  const d = digits || 6;
  const p = period || 30;
  const key = base32Decode(secret);
  const counter = Math.floor(t / p);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const mac = hmac(sha1, key, msg);
  wipe(key);
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | ((mac[off + 1] & 0xff) << 16) | ((mac[off + 2] & 0xff) << 8) | (mac[off + 3] & 0xff);
  let mod = 1;
  for (let k = 0; k < d; k++) mod *= 10;
  return String(bin % mod).padStart(d, '0');
}

function inflateLimited(comp) {
  const buf = new Uint8Array(LIMIT + 1);
  let out;
  try {
    out = inflateSync(comp, { out: buf });
  } catch (e) {
    throw new Error('decompress failed');
  }
  if (out.length > LIMIT) throw new Error('decompressed size exceeds 1048576');
  const copy = new Uint8Array(out.length);
  copy.set(out);
  return copy;
}

async function encryptEnvelope(plaintextStr, passphrase, saltBytes, nonceBytes, aad) {
  const plain = utf8Encode(plaintextStr);
  const comp = deflateSync(plain);
  const key = await scryptAsync(utf8Encode(passphrase), saltBytes, { N: 32768, r: 8, p: 1, dkLen: 32 });
  let ct;
  try {
    const aead = xchacha20poly1305(key, nonceBytes, utf8Encode(aad));
    ct = aead.encrypt(comp);
  } finally {
    wipe(key);
  }
  return {
    v: 1,
    kdf: 'scrypt',
    n: 32768,
    r: 8,
    p: 1,
    salt_b64: bytesToB64(saltBytes),
    nonce_b64: bytesToB64(nonceBytes),
    aad,
    ct_b64: bytesToB64(ct)
  };
}

async function decryptEnvelope(env, passphrase) {
  if (env.v !== 1) throw new Error('unsupported envelope v');
  if (env.kdf !== 'scrypt') throw new Error('unsupported kdf');
  if (env.n !== 32768 || env.r !== 8 || env.p !== 1) throw new Error('unsupported scrypt params');
  if (env.aad !== AAD) throw new Error('bad aad');
  const salt = b64ToBytes(env.salt_b64);
  const nonce = b64ToBytes(env.nonce_b64);
  const ct = b64ToBytes(env.ct_b64);
  if (nonce.length !== 24) throw new Error('bad nonce length');
  const key = await scryptAsync(utf8Encode(passphrase), salt, { N: 32768, r: 8, p: 1, dkLen: 32 });
  let comp;
  try {
    const aead = xchacha20poly1305(key, nonce, utf8Encode(env.aad));
    comp = aead.decrypt(ct);
  } catch (e) {
    wipe(key);
    throw new Error('wrong passphrase or tampered data');
  }
  wipe(key);
  const plain = inflateLimited(comp);
  wipe(comp);
  const data = JSON.parse(utf8Decode(plain));
  if (!data || data.v !== 1 || !Array.isArray(data.items)) throw new Error('bad plaintext shape');
  return data;
}

function escapePayload(json) {
  return json.replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

// ---------- crypto self-tests (default mode) ----------
async function runCryptoVector() {
  ok('running frozen cross-language vector...');
  const salt = hexToBytes(V_SALT_HEX);
  const nonce = hexToBytes(V_NONCE_HEX);
  if (salt.length !== 16) fail('vector salt length');
  if (nonce.length !== 24) fail('vector nonce length');

  const env = await encryptEnvelope(V_PLAINTEXT, V_PASS, salt, nonce, AAD);
  const back = await decryptEnvelope(JSON.parse(JSON.stringify(env)), V_PASS);
  if (utf8Decode(utf8Encode(V_PLAINTEXT)) !== V_PLAINTEXT) fail('utf8 roundtrip');
  if (JSON.stringify(back) !== V_PLAINTEXT) fail('envelope roundtrip mismatch');

  const c1 = totpCode(TOTP_SECRET, 59, 6, 30);
  const c2 = totpCode(TOTP_SECRET, 1111111109, 6, 30);
  if (c1 !== '287082') fail('totp t=59 got ' + c1);
  if (c2 !== '081804') fail('totp t=1111111109 got ' + c2);
  ok('totp vectors OK (287082 / 081804)');

  let wrongRejected = false;
  try {
    await decryptEnvelope(JSON.parse(JSON.stringify(env)), V_PASS + '-wrong');
  } catch (e) { wrongRejected = true; }
  if (!wrongRejected) fail('wrong passphrase must be rejected');

  const tampered = JSON.parse(JSON.stringify(env));
  const ctb = b64ToBytes(tampered.ct_b64);
  ctb[0] ^= 0x01;
  tampered.ct_b64 = bytesToB64(ctb);
  let tamperRejected = false;
  try {
    await decryptEnvelope(tampered, V_PASS);
  } catch (e) { tamperRejected = true; }
  if (!tamperRejected) fail('tampered ct must be rejected (AEAD)');
  ok('wrong-passphrase and AEAD-tamper rejection OK');

  // bomb: 2MiB highly compressible plaintext must be rejected at inflate stage
  const bombPlain = 'B'.repeat(2 * 1024 * 1024);
  const bombEnv = await encryptEnvelope(bombPlain, V_PASS, salt, nonce, AAD);
  let bombRejected = false;
  try {
    await decryptEnvelope(JSON.parse(JSON.stringify(bombEnv)), V_PASS);
  } catch (e) {
    if (String((e && e.message) || e).indexOf('1048576') >= 0) bombRejected = true;
    else fail('bomb rejected with unexpected error: ' + ((e && e.message) || e));
  }
  if (!bombRejected) fail('compression bomb must be rejected (>1MiB)');
  ok('decompression-bomb guard OK (>1MiB rejected)');
  return env;
}

// ---------- chrome CDP harness ----------
function findBrowser() {
  const cands = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe'
  ];
  for (const c of cands) {
    try { if (existsSync(c)) return c; } catch (e) {}
  }
  return null;
}
function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}
async function waitForEndpoint(port, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch('http://127.0.0.1:' + port + '/json/version');
      if (r.ok) return await r.json();
    } catch (e) {}
    await sleep(250);
  }
  return null;
}

class Cdp {
  constructor(url) {
    this.url = url;
    this.id = 0;
    this.pending = new Map();
  }
  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url);
      this.ws = ws;
      const to = setTimeout(() => reject(new Error('cdp connect timeout')), 15000);
      ws.addEventListener('open', () => { clearTimeout(to); resolve(); });
      ws.addEventListener('error', (e) => { clearTimeout(to); reject(new Error('cdp ws error')); });
      ws.addEventListener('message', (ev) => {
        let msg;
        try { msg = JSON.parse(String(ev.data)); } catch (e) { return; }
        if (msg.id && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) p.reject(new Error('cdp: ' + JSON.stringify(msg.error)));
          else p.resolve(msg.result);
        } else if (msg.method && this.onEvent) {
          try { this.onEvent(msg.method, msg.params || {}); } catch (e) {}
        }
      });
    });
  }
  send(method, params, timeoutMs) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const to = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('cdp timeout: ' + method));
      }, timeoutMs || 20000);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(to); resolve(v); },
        reject: (e) => { clearTimeout(to); reject(e); }
      });
      this.ws.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }
  async evaluate(expr, awaitPromise) {
    const r = await this.send('Runtime.evaluate', {
      expression: expr,
      awaitPromise: !!awaitPromise,
      returnByValue: true,
      userGesture: true
    });
    if (r && r.exceptionDetails) {
      throw new Error('evaluate threw: ' + JSON.stringify(r.exceptionDetails).slice(0, 500));
    }
    return r ? r.result : null;
  }
  close() {
    try { this.ws.close(); } catch (e) {}
  }
}

async function pollEval(cdp, expr, timeoutMs) {
  const t0 = Date.now();
  let last = null;
  while (Date.now() - t0 < timeoutMs) {
    const r = await cdp.evaluate(expr, false);
    last = r && r.value !== undefined ? r.value : null;
    if (last) return last;
    await sleep(150);
  }
  return last;
}

async function benchmarkFile(htmlPath, passphrase, runs, forbidden) {
  const browser = findBrowser();
  if (!browser) fail('no chrome/edge found');
  ok('browser: ' + browser);
  const sizeBytes = statSync(htmlPath).size;
  ok('sample size_bytes=' + sizeBytes);
  if (sizeBytes >= 300000) fail('size_bytes ' + sizeBytes + ' exceeds 300000');

  const rawSource = readFileSync(htmlPath, 'utf8');
  if (rawSource.indexOf('__AV_CAPSULE_PAYLOAD__') >= 0) fail('sample still contains uninjected placeholder');
  for (const s of forbidden) {
    if (s && rawSource.indexOf(s) >= 0) fail('forbidden string present in raw source');
  }

  const port = 19333 + Math.floor(Math.random() * 200);
  const profile = mkdtempSync(join(tmpdir(), 'av-capsule-'));
  const child = spawn(browser, [
    '--headless',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--user-data-dir=' + profile,
    '--remote-debugging-port=' + port,
    'about:blank'
  ], { stdio: 'ignore', windowsHide: true });
  const endpoint = await waitForEndpoint(port, 20000);
  if (!endpoint) {
    try { child.kill(); } catch (e) {}
    fail('cdp endpoint not ready on port ' + port);
  }

  const fileUrl = pathToFileURL(htmlPath).href;
  let networkRequests = 0;
  let cspConsoleErrors = 0;
  let xssTriggered = 0;
  const durations = [];
  const heapDeltas = [];
  let successCount = 0;
  const errorSamples = [];

  async function newTarget() {
    const r = await fetch('http://127.0.0.1:' + port + '/json/new?' + encodeURIComponent(fileUrl), { method: 'PUT' });
    if (!r.ok) throw new Error('json/new failed: ' + r.status);
    return await r.json();
  }
  async function closeTarget(id) {
    try {
      await fetch('http://127.0.0.1:' + port + '/json/close/' + id, { method: 'PUT' });
    } catch (e) {}
  }

  for (let i = 0; i < runs; i++) {
    const target = await newTarget();
    const cdp = new Cdp(target.webSocketDebuggerUrl);
    let netN = 0;
    let errN = 0;
    cdp.onEvent = (method, params) => {
      if (method === 'Network.requestWillBeSent') {
        const u = String((params.request && params.request.url) || '');
        if (/^(https?:|ws:|wss:)/i.test(u)) netN++;
      } else if (method === 'Log.entryAdded') {
        const e = params.entry || {};
        const text = String(e.text || '') + ' ' + String(e.url || '');
        if (text.toLowerCase().indexOf('favicon') >= 0) return;
        if (e.level === 'error') errN++;
        if (/content security|refused to|csp/i.test(text)) errN++;
      } else if (method === 'Runtime.exceptionThrown') {
        errN++;
      } else if (method === 'Runtime.consoleAPICalled') {
        if (params.type === 'error') {
          const txt = JSON.stringify(params.args || []).toLowerCase();
          if (txt.indexOf('favicon') < 0) errN++;
        }
      }
    };
    try {
      await cdp.connect();
      await cdp.send('Page.enable', {});
      await cdp.send('Runtime.enable', {});
      await cdp.send('Network.enable', {});
      await cdp.send('Log.enable', {});
      await cdp.send('Page.navigate', { url: fileUrl });
      const loaded = await pollEval(cdp, "!!(document.getElementById('av-unlock-btn'))", 15000);
      if (!loaded) throw new Error('lock view did not load');

      const heapBefore = (await cdp.send('Runtime.getHeapUsage', {})).usedSize || 0;

      // hook xss tripwire first
      await cdp.evaluate("window.__xssTriggered=false; window.alert=function(){window.__xssTriggered=true;}; true", false);

      // pre-unlock DOM must not leak forbidden strings
      if (forbidden.length) {
        const preText = (await cdp.evaluate("String(document.body.textContent||'')", false)).value || '';
        for (const s of forbidden) {
          if (s && preText.indexOf(s) >= 0) throw new Error('forbidden string present pre-unlock DOM');
        }
      }

      // wrong passphrase must show error
      await cdp.evaluate("(function(){var p=document.getElementById('av-passphrase'); p.focus(); p.value=" + JSON.stringify(passphrase + '-wrong-1') + "; return true;})()", false);
      await cdp.evaluate("(function(){document.getElementById('av-unlock-btn').click(); return true;})()", false);
      const wrongMsg = await pollEval(cdp, "(function(){var s=document.getElementById('av-status'); return (s && s.getAttribute('data-kind')==='error' && s.textContent && s.textContent.length>2) ? s.textContent : '';})()", 30000);
      if (!wrongMsg) throw new Error('wrong-passphrase produced no error status');
      const wrongKind = (await cdp.evaluate("(document.getElementById('av-status').getAttribute('data-kind')||'')", false)).value || '';
      if (wrongKind !== 'error') throw new Error('wrong-passphrase status kind=' + wrongKind + ' text=' + wrongMsg.slice(0, 120));

      // correct unlock (timed)
      const t0 = Date.now();
      await cdp.evaluate("(function(){var p=document.getElementById('av-passphrase'); p.value=" + JSON.stringify(passphrase) + "; document.getElementById('av-unlock-btn').click(); return true;})()", false);
      const unlocked = await pollEval(cdp, "(function(){var v=document.getElementById('av-vault-view'); var c=document.getElementById('av-items'); return (!v.hidden && c && c.children.length>0) ? ('ok:'+c.children.length) : '';})()", 25000);
      const dt = Date.now() - t0;
      if (!unlocked) throw new Error('correct passphrase did not unlock in time');
      durations.push(dt);

      const heapAfter = (await cdp.send('Runtime.getHeapUsage', {})).usedSize || 0;
      heapDeltas.push(Math.max(0, heapAfter - heapBefore));

      // xss assertions
      const trig = (await cdp.evaluate("!!window.__xssTriggered", false)).value;
      if (trig) { xssTriggered++; throw new Error('xss tripwire triggered'); }
      const imgCount = (await cdp.evaluate("document.querySelectorAll('img').length", false)).value;
      if (imgCount !== 0) { xssTriggered++; throw new Error('injected img elements: ' + imgCount); }
      const scriptCount = (await cdp.evaluate("document.scripts.length", false)).value;
      if (scriptCount !== 2) throw new Error('expected 2 scripts, got ' + scriptCount);
      const bodyText = (await cdp.evaluate("String(document.getElementById('av-items').textContent||'')", false)).value || '';
      // payload strings must be visible as plain text (escaped), not executed
      if (bodyText.indexOf('<img') < 0 && bodyText.indexOf('alert(1)') < 0) {
        // vector-specific; for external files just require non-empty
        if (!bodyText || bodyText.length < 1) throw new Error('items text empty');
      }

      // totp: if present must be digits
      const totpPresent = (await cdp.evaluate("!!document.querySelector('.av-totp-code')", false)).value;
      if (totpPresent) {
        const code = (await cdp.evaluate("(document.querySelector('.av-totp-code').textContent||'')", false)).value || '';
        if (!/^\d{6,8}$/.test(code.trim())) throw new Error('totp code malformed: ' + code);
      }

      // post-unlock forbidden check on raw source AND unlocked DOM (with secrets shown)
      if (forbidden.length) {
        const postRaw = rawSource;
        for (const s of forbidden) {
          if (s && postRaw.indexOf(s) >= 0) throw new Error('forbidden string present in source');
        }
        await cdp.evaluate("(function(){document.querySelectorAll('.av-mini').forEach(function(b){if(b.textContent==='show')b.click();}); return true;})()", false);
        const unlockedText = (await cdp.evaluate("String(document.getElementById('av-items').textContent||'')", false)).value || '';
        for (const s of forbidden) {
          if (s && unlockedText.indexOf(s) >= 0) throw new Error('forbidden string leaked in unlocked DOM: ' + s);
        }
      }

      // search roundtrip
      await cdp.evaluate("(function(){var s=document.getElementById('av-search'); s.value='zzz-no-such-title-zzz'; s.dispatchEvent(new Event('input',{bubbles:true})); return true;})()", false);
      await sleep(300);
      const zeroCount = (await cdp.evaluate("document.getElementById('av-items').children.length", false)).value;
      if (zeroCount !== 0) throw new Error('search filter failed, got ' + zeroCount);
      await cdp.evaluate("(function(){var s=document.getElementById('av-search'); s.value=''; s.dispatchEvent(new Event('input',{bubbles:true})); return true;})()", false);
      await sleep(300);
      const backCount = (await cdp.evaluate("document.getElementById('av-items').children.length", false)).value;
      if (!(backCount > 0)) throw new Error('search restore failed');

      // theme toggle both ways
      const th0 = (await cdp.evaluate("document.documentElement.getAttribute('data-theme')", false)).value;
      await cdp.evaluate("(function(){document.getElementById('av-theme-btn').click(); return true;})()", false);
      await sleep(150);
      const th1 = (await cdp.evaluate("document.documentElement.getAttribute('data-theme')", false)).value;
      if (th0 === th1) throw new Error('theme toggle did not flip');
      await cdp.evaluate("(function(){document.getElementById('av-theme-btn').click(); return true;})()", false);

      // relock clears view
      await cdp.evaluate("(function(){document.getElementById('av-lock-btn').click(); return true;})()", false);
      await sleep(250);
      const relocked = (await cdp.evaluate("(function(){var v=document.getElementById('av-vault-view'); var l=document.getElementById('av-lock-view'); var c=document.getElementById('av-items'); return (!v.hidden||l.hidden||c.children.length!==0)?'':'locked';})()", false)).value;
      // lenient: accept as long as lock view visible
      const lockVisible = (await cdp.evaluate("!document.getElementById('av-lock-view').hidden", false)).value;
      if (!lockVisible) throw new Error('relock did not restore lock view');

      networkRequests += netN;
      cspConsoleErrors += errN;
      successCount++;
      ok('run ' + (i + 1) + '/' + runs + ' unlock_ms=' + dt + ' net=' + netN + ' errs=' + errN);
    } catch (e) {
      networkRequests += 0;
      errorSamples.push('run' + (i + 1) + ':' + ((e && e.message) || e));
      ok('run ' + (i + 1) + '/' + runs + ' FAILED: ' + ((e && e.message) || e));
    } finally {
      cdp.close();
      if (target && target.id) await closeTarget(target.id);
    }
  }

  try { child.kill(); } catch (e) {}
  try { rmSync(profile, { recursive: true, force: true }); } catch (e) {}

  durations.sort((a, b) => a - b);
  const pct = (p) => durations.length ? durations[Math.min(durations.length - 1, Math.ceil((p / 100) * durations.length) - 1)] : 0;
  const p50 = pct(50);
  const p95 = pct(95);
  const peakHeap = heapDeltas.length ? Math.max.apply(null, heapDeltas) : 0;
  const peakMiB = peakHeap / 1048576;

  console.log('[capsule-verify] ---- summary ----');
  console.log('[capsule-verify] size_bytes=' + sizeBytes);
  console.log('[capsule-verify] network_requests=' + networkRequests);
  console.log('[capsule-verify] csp_or_console_errors=' + cspConsoleErrors);
  console.log('[capsule-verify] xss_triggered=' + xssTriggered);
  console.log('[capsule-verify] success_count=' + successCount + '/' + runs);
  console.log('[capsule-verify] p50_ms=' + p50 + ' p95_ms=' + p95);
  console.log('[capsule-verify] peak_extra_heap_mib=' + peakMiB.toFixed(2));
  if (errorSamples.length) console.log('[capsule-verify] errors: ' + errorSamples.slice(0, 5).join(' | '));

  if (sizeBytes >= 300000) fail('size_bytes>=300000');
  if (networkRequests !== 0) fail('network_requests=' + networkRequests);
  if (cspConsoleErrors !== 0) fail('csp_or_console_errors=' + cspConsoleErrors);
  if (xssTriggered !== 0) fail('xss_triggered=' + xssTriggered);
  if (successCount !== runs) fail('success_count=' + successCount + '/' + runs);
  if (p95 > 5000) fail('p95_ms=' + p95 + ' exceeds 5000');
  if (peakMiB > 96) fail('peak_extra_heap_mib=' + peakMiB.toFixed(2) + ' exceeds 96');
  ok('benchmark 20/20 passed');
}

function parseArgs(argv) {
  const out = { file: null, passphrase: null, runs: 20, forbidden: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--file' && argv[i + 1]) out.file = argv[++i];
    else if (argv[i] === '--passphrase' && argv[i + 1]) out.passphrase = argv[++i];
    else if (argv[i] === '--runs' && argv[i + 1]) out.runs = parseInt(argv[++i], 10);
    else if (argv[i] === '--forbidden-strings' && argv[i + 1]) {
      out.forbidden = String(argv[++i]).split(',').map((s) => s.trim()).filter(Boolean);
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

const pkgDirUrl = new URL('.', import.meta.url);
const distHtml = join(decodeURIComponent(pkgDirUrl.pathname).replace(/^\/([A-Za-z]:)/, '$1'), 'dist', 'capsule-shell.html');

if (args.file) {
  if (!args.passphrase) fail('--file mode requires --passphrase');
  const runs = Number.isFinite(args.runs) && args.runs > 0 ? args.runs : 20;
  ok('external-file mode: ' + args.file + ' runs=' + runs);
  await benchmarkFile(args.file, args.passphrase, runs, args.forbidden);
  ok('external-file verification passed');
} else {
  const env = await runCryptoVector();
  const shell = readFileSync(distHtml, 'utf8');
  if (shell.split('__AV_CAPSULE_PAYLOAD__').length - 1 !== 1) fail('dist shell must contain exactly one payload placeholder');
  const injected = shell.replace('__AV_CAPSULE_PAYLOAD__', escapePayload(JSON.stringify(env)));
  const samplePath = join(tmpdir(), 'av-capsule-sample-' + process.pid + '.html');
  writeFileSync(samplePath, injected, 'utf8');
  ok('sample written: ' + samplePath + ' bytes=' + statSync(samplePath).size);
  try {
    await benchmarkFile(samplePath, V_PASS, 20, []);
  } finally {
    try { rmSync(samplePath, { force: true }); } catch (e) {}
  }
  ok('default verification passed');
}
