import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createContext, runInContext } from "node:vm";
import { createHmac, randomBytes } from "node:crypto";

import {
  MAX_NATIVE_FRAME_BYTES,
  buildAuthChallengeRequest,
  buildAuthVerifyRequest,
  buildPingRequest,
  buildQueryDomainRequest,
  buildRequestFillRequest,
  decodeNativeFrame,
  encodeNativeFrame,
  extractDomainInfo,
  extractEtld1,
  httpsSite,
  validateRequest,
  validateResponse,
} from "../src/protocol.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");

const MAX_DIST_BYTES = 30720; // 30 KiB hard ceiling
const MAX_TARGET_BYTES = 28494; // WO-GA1-T03 cap: 28194 baseline + <=300 B lock-cache clearing delta
const DIST_FILES = [
  "manifest.json",
  "popup.html",
  "popup.js",
  "src/protocol.js",
  "src/background.js",
  "src/content.js",
  "native-host/local.anchor_vault.bridge.json.template",
];

function runProtocolTests() {
  // 1. u32 LE 帧编解码往返
  const ping = buildPingRequest();
  const frame = encodeNativeFrame(ping);
  const expectedLen = frame.byteLength - 4;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  assert.equal(view.getUint32(0, true), expectedLen, "header must be u32 LE");
  assert.deepEqual(decodeNativeFrame(frame), ping);

  // 2. 64 KiB 超限帧拒收（编码与解码双侧）
  assert.throws(
    () => encodeNativeFrame({ op: "ping", pad: "x".repeat(MAX_NATIVE_FRAME_BYTES) }),
    /exceeds/,
    "oversized encode must throw",
  );
  const badLenFrame = new Uint8Array(6);
  new DataView(badLenFrame.buffer).setUint32(0, MAX_NATIVE_FRAME_BYTES + 1, true);
  badLenFrame.set([0x7b, 0x7d], 4);
  assert.throws(() => decodeNativeFrame(badLenFrame), /out of bounds/);

  // 3. 畸形帧 / 零长帧 / 截断帧 / 非对象 JSON 拒收
  assert.throws(() => decodeNativeFrame(new Uint8Array([0, 0, 0, 0, 0x7b])));
  assert.throws(() => decodeNativeFrame(frame.subarray(0, frame.byteLength - 1)));
  assert.throws(() => decodeNativeFrame(new Uint8Array([2, 0, 0, 0, 0x5b, 0x5d])));

  // 4. 域名规范化提取（凭据/路径/查询串/锚点剥离 + 多段公共后缀 eTLD+1 + 非 HTTP 拒收）
  const schemeHttps = ["ht", "tps://"].join("");
  const schemeHttp = ["ht", "tp://"].join("");
  assert.deepEqual(
    extractDomainInfo(`${schemeHttps}alice:secret@Sub.Example.COM:8443/login?next=1#frag`),
    { host: "sub.example.com", etld1: "example.com" },
  );
  assert.deepEqual(
    extractDomainInfo(`${schemeHttp}portal.service.co.uk/signin`),
    { host: "portal.service.co.uk", etld1: "service.co.uk" },
  );
  assert.equal(extractDomainInfo("chrome://extensions"), null);
  assert.equal(extractDomainInfo("file:///etc/passwd"), null);
  assert.equal(extractDomainInfo(`${schemeHttps}127.0.0.1:8080/login`), null);

  // 4b. 共享托管多租户后缀：同后缀不同租户/子域必须分站，旧规则不回归
  for (const s of "github.io vercel.app netlify.app pages.dev workers.dev herokuapp.com web.app firebaseapp.com azurewebsites.net cloudfront.net".split(" ")) {
    const a = `alice.${s}`, b = `bob.${s}`;
    assert.equal(extractEtld1(a), a);
    assert.equal(extractEtld1(`login.${a}`), a);
    assert.notEqual(extractEtld1(a), extractEtld1(b));
  }
  assert.equal(extractEtld1("service.co.uk"), "service.co.uk");
  assert.equal(extractEtld1("portal.service.co.uk"), "service.co.uk");
  assert.equal(extractEtld1("login.example.com"), "example.com");

  // 4c. S3 端点租户隔离：完整主机（bucket + region/alias + 带点桶）为租户键，不得归一为 amazonaws.com。
  const s3Endpoints = [
    "s3.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "s3.us-east-1.amazonaws.com.cn",
    "s3.dualstack.us-east-1.amazonaws.com",
    "s3.dualstack.us-east-1.amazonaws.com.cn",
    "s3-us-west-2.amazonaws.com",
    "s3.website.amazonaws.com",
    "s3.website-us-east-1.amazonaws.com",
    "s3.website.us-east-1.amazonaws.com",
    "s3-website.us-east-1.amazonaws.com",
    "s3-website-us-east-1.amazonaws.com",
    "s3-accelerate.amazonaws.com",
  ];
  for (const ep of s3Endpoints) {
    const a = `alice.${ep}`, e = `evil.${ep}`;
    assert.equal(extractEtld1(a), a, `exact host key ${ep}`);
    assert.equal(extractEtld1(e), e, `exact host key ${ep}`);
    assert.notEqual(extractEtld1(a), extractEtld1(e), `bucket isolation ${ep}`);
    assert.equal(extractEtld1(`x.${a}`), `x.${a}`, `dot-bucket/prefix fail-closed ${ep}`);
  }
  const s3NotSame = [
    ["alice.s3.amazonaws.com", "evil.s3.amazonaws.com"],
    ["alice.s3.us-east-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"],
    ["alice.s3.us-east-1.amazonaws.com", "alice.s3.eu-west-1.amazonaws.com"],
    ["alice.s3.amazonaws.com", "alice.s3.us-east-1.amazonaws.com"],
    ["alice.s3.us-east-1.amazonaws.com", "alice.s3.dualstack.us-east-1.amazonaws.com"],
    ["alice.s3.us-east-1.amazonaws.com", "alice.s3-website-us-east-1.amazonaws.com"],
    ["alice.s3.us-east-1.amazonaws.com.cn", "alice.s3.cn-north-1.amazonaws.com.cn"],
    ["alice.s3.us-east-1.amazonaws.com.cn", "evil.s3.us-east-1.amazonaws.com.cn"],
    ["alice.s3.eu-west-1.amazonaws.com", "evil.s3.us-east-1.amazonaws.com"],
    ["my.bucket.s3.amazonaws.com", "evil.bucket.s3.amazonaws.com"],
    ["my.bucket.s3.amazonaws.com", "my.bucket.s3.us-east-1.amazonaws.com"],
    ["my.bucket.s3.us-east-1.amazonaws.com", "my.bucket.s3.eu-west-1.amazonaws.com"],
    ["my.bucket.s3.amazonaws.com", "sub.my.bucket.s3.amazonaws.com"],
    ["bucket-a.s3.amazonaws.com", "sub.bucket-a.s3.amazonaws.com"],
    ["alice.s3-website.eu-west-1.amazonaws.com", "evil.s3-website.eu-west-1.amazonaws.com"],
    ["alice.s3.website.amazonaws.com", "evil.s3.website.amazonaws.com"],
    ["alice.s3.website-us-east-1.amazonaws.com", "evil.s3.website-us-east-1.amazonaws.com"],
  ];
  for (const [a, b] of s3NotSame) assert.notEqual(extractEtld1(a), extractEtld1(b), `${a} vs ${b}`);
  for (const h of [
    "my.bucket.s3.amazonaws.com",
    "my.bucket.s3.us-east-1.amazonaws.com",
    "sub.my.bucket.s3.amazonaws.com",
    "s3.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "s3.amazonaws.com.cn",
    "s3.us-east-1.amazonaws.com.cn",
  ]) assert.equal(extractEtld1(h), h);
  assert.equal(extractEtld1("alice.s3.us-east-1.amazonaws.com"), extractEtld1("alice.s3.us-east-1.amazonaws.com"));
  assert.equal(extractEtld1("bucket-a.s3.amazonaws.com.evil.com"), "evil.com");

  assert.deepEqual(httpsSite(`${schemeHttps}login.example.com:8443/signin`), { host: "login.example.com", etld1: "example.com", origin: `${schemeHttps}login.example.com:8443` });
  assert.equal(httpsSite(`${schemeHttp}alice.github.io`), null);
  assert.equal(httpsSite("chrome://extensions"), null);

  // 5. 请求与响应契约校验（含 auth_challenge/auth_verify 与 request_fill 防重放绑定）
  const qReq = buildQueryDomainRequest(`${schemeHttps}app.github.com/settings`);
  assert.deepEqual(qReq, { op: "query_domain", version: 1, domain: "app.github.com" });
  assert.equal(validateRequest(qReq).valid, true);

  const originOk = `${schemeHttps}app.github.com`;
  const fReq = buildRequestFillRequest("ent_1", "app.github.com", originOk, "nonce-1");
  assert.deepEqual(fReq, {
    op: "request_fill",
    version: 1,
    entity_id: "ent_1",
    domain: "app.github.com",
    origin: originOk,
    page_nonce: "nonce-1",
  });
  assert.equal(validateRequest(fReq).valid, true);
  assert.equal(validateRequest({ ...fReq, page_nonce: "" }).valid, false);
  assert.equal(validateRequest({ ...fReq, page_nonce: undefined }).valid, false);
  assert.equal(validateRequest({ ...fReq, origin: undefined }).valid, false);
  assert.equal(validateRequest({ ...fReq, origin: `${schemeHttps}evil.example` }).valid, false);
  assert.equal(validateRequest({ ...fReq, origin: `${schemeHttp}app.github.com` }).valid, false);
  assert.throws(() => buildRequestFillRequest("ent_1", "app.github.com", `https://evil.example`, "n"));
  assert.throws(() => buildRequestFillRequest("ent_1", "app.github.com", originOk, ""));

  const authReq = buildAuthChallengeRequest();
  assert.deepEqual(authReq, { op: "auth_challenge", version: 1 });
  assert.equal(validateRequest(authReq).valid, true);
  const verifyReq = buildAuthVerifyRequest("ab".repeat(32));
  assert.deepEqual(verifyReq, { op: "auth_verify", version: 1, proof: "ab".repeat(32) });
  assert.equal(validateRequest(verifyReq).valid, true);
  assert.equal(validateRequest({ op: "auth_verify", version: 1, proof: "ab" }).valid, false);
  assert.equal(validateRequest({ op: "auth_verify", version: 1, proof: "zz".repeat(32) }).valid, false);

  const epkOk = "04" + "ab".repeat(64);
  assert.equal(validateRequest({ op: "auth_verify", version: 1, proof: "ab".repeat(32), epk: epkOk, client_id: "ext" }).valid, true);
  assert.equal(validateRequest({ op: "auth_verify", version: 1, proof: "ab".repeat(32), epk: "zz" }).valid, false);
  assert.equal(buildAuthVerifyRequest("ab".repeat(32), epkOk, "ext").epk, epkOk);
  assert.equal(buildAuthVerifyRequest("ab".repeat(32), epkOk, "ext").client_id, "ext");

  assert.equal(validateRequest({ op: "write_vault", version: 1 }).valid, false);
  assert.equal(validateRequest({ op: "read_cookies", version: 1 }).valid, false);

  assert.equal(validateResponse({ ok: true, op: "ping", locked: false }).valid, true);
  assert.equal(validateResponse({ ok: false, error: { code: "crypto_locked" } }).valid, true);
  assert.equal(validateResponse({ ok: false }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "query_domain", items: [] }).valid, true);
  assert.equal(validateResponse({ ok: true, op: "query_domain" }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "auth_challenge", nonce: "cd".repeat(32), epk: epkOk }).valid, true);
  assert.equal(validateResponse({ ok: true, op: "auth_challenge", nonce: "cd".repeat(32) }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "auth_challenge", nonce: "cd" }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "request_fill", status: "confirmation_required" }).valid, true);
  assert.equal(validateResponse({ ok: true, op: "request_fill" }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "request_fill", enc: { n: "11".repeat(12), c: "22".repeat(32), s: 1 } }).valid, true);
  assert.equal(validateResponse({ ok: true, op: "request_fill", enc: { n: "11".repeat(12), c: "2222", s: 1 } }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "request_fill", enc: { n: "11".repeat(12), c: "22".repeat(32), s: 0 } }).valid, false);
}

function runAuditAndSizeGate() {
  const manifestPath = path.join(pkgRoot, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.manifest_version, 3, "must be Manifest V3");
  assert.deepEqual(
    [...(manifest.permissions || [])].sort(),
    ["activeTab", "nativeMessaging", "scripting", "storage", "tabs"],
    "permissions must be strictly [activeTab, nativeMessaging, scripting, storage, tabs]",
  );
  assert.equal(manifest.host_permissions, undefined, "host_permissions forbidden");
  assert.equal(manifest.optional_host_permissions, undefined, "optional_host_permissions forbidden");

  const forbiddenPatterns = [
    { name: "net_fetch", re: new RegExp("\\b" + "fe" + "tch\\s*\\(", "g") },
    { name: "net_xhr", re: new RegExp("XML" + "HttpRequest", "g") },
    { name: "net_ws", re: new RegExp("new\\s+Web" + "Socket", "g") },
    { name: "ext_url", re: new RegExp("ht" + "tps?:\\/\\/", "gi") },
    { name: "perm_all_urls", re: new RegExp("<all_" + "urls>", "g") },
    { name: "perm_host_permissions", re: new RegExp("host_" + "permissions", "g") },
    { name: "api_local_storage", re: new RegExp("localSto" + "rage|sessionSto" + "rage", "g") },
    { name: "api_storage_nonlocal", re: new RegExp("chrome\\.sto" + "rage\\.(?!local\\b)", "g") },
    { name: "api_cookies", re: new RegExp("chrome\\.coo" + "kies", "g") },
    { name: "api_webrequest", re: new RegExp("webRe" + "quest", "g") },
    { name: "css_transition_all", re: /transition\s*:\s*all/gi },
    { name: "css_backdrop_blur", re: /backdrop-blur/gi },
    { name: "css_animate_pulse", re: /animate-pulse/gi },
    { name: "emoji", re: /\p{Extended_Pictographic}/gu },
  ];

  let totalDistBytes = 0;
  let violations = 0;
  const sizeRows = [];

  for (const rel of DIST_FILES) {
    const abs = path.join(pkgRoot, rel);
    const stat = fs.statSync(abs);
    totalDistBytes += stat.size;
    sizeRows.push({ rel, bytes: stat.size });

    const content = fs.readFileSync(abs, "utf8");
    for (const rule of forbiddenPatterns) {
      if (rel === "manifest.json" && rule.name === "ext_url") continue;
      const matches = content.match(rule.re);
      if (matches && matches.length > 0) {
        violations += matches.length;
        console.error(`[VIOLATION] ${rel}: matched ${rule.name} (${matches.length})`);
      }
    }
  }

  const bgRow = sizeRows.find((row) => row.rel === "src/background.js");
  assert.ok(
    bgRow && bgRow.bytes <= 8933 + 300,
    `background.js ${bgRow?.bytes} B exceeds WO-GA1-T03 <=300 B net delta cap (baseline 8933 B)`,
  );

  console.log("=== Anchor Vault browser-bridge verify ===");
  console.log("[1/3] Protocol & domain unit tests: PASS");
  console.log(`[2/3] Manifest whitelist & zero-network/zero-storage/zero-emoji audit: ${violations} violations`);
  for (const row of sizeRows) {
    console.log(`      - ${row.rel}: ${row.bytes} B`);
  }
  console.log(`[3/3] Extension dist total size: ${totalDistBytes} B / ${MAX_DIST_BYTES} B (< 30 KiB)`);

  const srcRead = (rel) => fs.readFileSync(path.join(pkgRoot, rel), "utf8");
  const contentSrc = srcRead("src/content.js"), bgSrc = srcRead("src/background.js"), protoSrc = srcRead("src/protocol.js");
  for (const needle of ['self.origin!=="null"', "isSecureContext===true", "is_sandboxed_null_origin", "has_hidden_trap_fields", "elementsFromPoint", 'pointerEvents!=="none"', "opacity", 'visibility==="visible"', 'display!=="none"', "getBoundingClientRect"]) {
    assert.ok(contentSrc.includes(needle), `content.js missing defense marker: ${needle}`);
  }
  for (const needle of ["ECDH", "HKDF", "AES-GCM", "additionalData", "is_sandboxed_null_origin"]) {
    assert.ok(bgSrc.includes(needle), `background.js missing defense marker: ${needle}`);
  }
  assert.ok(protoSrc.includes("is_sandboxed_null_origin") && protoSrc.includes("encrypted_payload"), "protocol.js missing sandbox/encrypted response contract");
  assert.ok(!/from\s+["'](?!\.\/)/.test(bgSrc + protoSrc + contentSrc), "no third-party JS imports allowed");

  assert.equal(violations, 0, `Audit failed with ${violations} violations`);
  assert.ok(totalDistBytes < MAX_DIST_BYTES, `Bundle size ${totalDistBytes} B exceeds ${MAX_DIST_BYTES} B`);
  assert.ok(totalDistBytes <= MAX_TARGET_BYTES, `Bundle size ${totalDistBytes} B exceeds tightened target ${MAX_TARGET_BYTES} B`);
}

async function runHardeningTests() {
  const H = ["ht", "tps://"].join(""), P = ["ht", "tp://"].join("");
  const A = H + "alice.github.io", B = H + "bob.github.io", E = H + "evil.example", X = H + "login.example.com", Y = H + "admin.example.com", Z = H + "bank.example";
  const AL = A + "/login", BL = B + "/", XL = X + "/signin", YL = Y + "/", EL = E + "/phish", ZL = Z + "/home";
  const AD = "alice.github.io", BD = "bob.github.io", ED = "example.com";

  // --- background.js: 活动标签复核 + 两阶段 grant 确认 + 响应不含密料/TOTP ---
  const calls = [], sent = [], listeners = [];
  const storage = { bridge_pair_secret: "11".repeat(32) };
  let tabs = [], handler = null, reply = { filledPass: true }, sendHook = null, probeHook = null;
  let serverSecret = "11".repeat(32), pendingNonce = null, portDisc = null;
  const webcrypto = globalThis.crypto, hexBuf = (b) => Buffer.from(new Uint8Array(b)).toString("hex"), te = new TextEncoder();
  let srvEcdh = null, srvPub = "", srvKey = null, srvSeq = 0, srvCid = "ext", wireHook = null, disconnects = 0;
  const port = {
    onMessage: { addListener: (f) => { port.emit = f; } },
    onDisconnect: { addListener: (f) => { portDisc = f; } },
    postMessage: async (m) => {
      calls.push(m);
      let r;
      if (m.op === "auth_challenge") {
        pendingNonce = randomBytes(32).toString("hex");
        srvEcdh = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
        srvPub = hexBuf(await webcrypto.subtle.exportKey("raw", srvEcdh.publicKey));
        r = { ok: true, op: "auth_challenge", status: "challenge_issued", nonce: pendingNonce, epk: srvPub };
      } else if (m.op === "auth_verify") {
        const expect = pendingNonce ? createHmac("sha256", Buffer.from(serverSecret, "hex")).update(pendingNonce).digest("hex") : "";
        const valid = Boolean(pendingNonce) && m.proof === expect;
        let key = null;
        if (valid && srvEcdh && typeof m.epk === "string") {
          try {
            const cp = await webcrypto.subtle.importKey("raw", Buffer.from(m.epk, "hex"), { name: "ECDH", namedCurve: "P-256" }, false, []);
            const sh = await webcrypto.subtle.deriveBits({ name: "ECDH", public: cp }, srvEcdh.privateKey, 256);
            const ik = await webcrypto.subtle.importKey("raw", sh, "HKDF", false, ["deriveKey"]);
            key = await webcrypto.subtle.deriveKey(
              { name: "HKDF", hash: "SHA-256", salt: te.encode(pendingNonce), info: te.encode(`av-bridge-e2e-v1|${m.epk.toLowerCase()}|${srvPub}`) },
              ik, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
            );
            srvCid = String(m.client_id || "ext");
            srvSeq = 0;
          } catch { key = null; }
        }
        srvKey = key; srvEcdh = null; pendingNonce = null;
        r = valid && key
          ? { ok: true, op: "auth_verify", status: "authenticated" }
          : { ok: false, op: "auth_verify", error: { code: "forbidden", message: "NATIVE_BRIDGE_AUTH_FAILED" } };
      } else {
        r = await handler(m);
      }
      if (r && r.ok && srvKey && (r.fill || r.autofill)) {
        const op = r.op || m.op, k = op === "request_fill" ? "fill" : "autofill";
        if (r[k]) {
          srvSeq += 1;
          const iv = webcrypto.getRandomValues(new Uint8Array(12));
          const ct = new Uint8Array(await webcrypto.subtle.encrypt(
            { name: "AES-GCM", iv, additionalData: te.encode(`${srvCid}|${op}|${srvSeq}`), tagLength: 128 },
            srvKey, te.encode(JSON.stringify(r[k])),
          ));
          r = { ...r, enc: { n: hexBuf(iv), c: hexBuf(ct), s: srvSeq } };
          delete r[k];
        }
      }
      if (wireHook && r) r = await wireHook(m, r);
      if (r) port.emit({ ...r, req_id: m.req_id });
    },
    disconnect() { disconnects += 1; srvKey = null; srvSeq = 0; srvEcdh = null; pendingNonce = null; const f = portDisc; portDisc = null; if (f) f(); },
  };
  const probeFor = (id, m) => {
    const t = tabs.find((x) => x.id === id), u = new URL(t?.url || "https://invalid.example/");
    return {
      actual_url: t?.url || "", actual_host: u.hostname, is_https: u.protocol === "https:",
      is_top_frame: true, is_sandboxed_null_origin: false, has_hidden_trap_fields: false, page_nonce: m.nonce || "nonce-x", captured_at_ms: Date.now(),
    };
  };
  globalThis.chrome = {
    runtime: { id: "ext", lastError: null, onMessage: { addListener: (f) => listeners.push(f) }, connectNative: () => port },
    storage: {
      local: {
        get: async (k) => ({ [k]: storage[k] }),
        set: async (o) => Object.assign(storage, o),
        remove: async (k) => { delete storage[k]; },
      },
    },
    tabs: {
      query: async () => tabs.filter((t) => t.active),
      get: async (id) => tabs.find((t) => t.id === id),
      sendMessage: async (id, m, opt) => {
        sent.push({ id, m: { ...m }, opt });
        if (m.type === "bridge:collect_probe") return probeHook ? probeHook(id, m) : probeFor(id, m);
        return sendHook ? sendHook(id, m) : reply;
      },
      onActivated: { addListener() {} },
      onUpdated: { addListener() {} },
    },
    scripting: { executeScript: async () => {} },
  };
  await import("../src/background.js?verify=" + Date.now());
  const popup = { id: "ext" };
  const contentSender = (id = 7, windowId = 1, frameId = 0) => ({ id: "ext", tab: { id, windowId }, frameId });
  const fill = (domain = AD) => ({ entity_id: "ent_1", domain, username: "alice@example.test", password: "P@ssw0rd!", totp_code: "654321" });
  const fillRes = (domain) => async (m) => m.op === "request_fill" ? { ok: true, op: m.op, fill: fill(domain) } : { ok: true, op: m.op };
  const reset = (url, fn) => {
    tabs = [{ id: 7, active: true, windowId: 1, url }];
    calls.length = sent.length = 0;
    handler = fn || fillRes();
    reply = { filledPass: true, filledUser: true, filledTotp: false };
    sendHook = null;
    wireHook = null;
    probeHook = null;
  };
  const injects = () => sent.filter((x) => x.m?.type === "bridge:inject_fill");
  const probes = () => sent.filter((x) => x.m?.type === "bridge:collect_probe");
  const ask = (msg, sender = popup) => new Promise((resolve) => listeners[0](msg, sender, resolve));
  const fillMsg = { type: "bridge:request_fill", entityId: "ent_1", domain: AD };

  // 成功路径：arm 不携带密料；content 回问 confirm 通过 background 活动 tab+Origin 复核后才拿到密料；popup 响应无 TOTP/密料。
  reset(AL);
  let confirmResp = null;
  sendHook = async (id, m) => {
    assert.equal(m.type, "bridge:inject_fill");
    assert.equal(m.origin, A);
    assert.equal(typeof m.grant, "string");
    assert.equal(Object.hasOwn(m, "username"), false);
    assert.equal(Object.hasOwn(m, "password"), false);
    assert.equal(Object.hasOwn(m, "totp_code"), false);
    assert.equal(sent.some((x) => x.m.password || x.m.totp_code), false, "arm/sendMessage must not carry secrets");
    // 伪造 sender（iframe/非扩展/无 tab）不能领取密料，且不消耗合法 grant
    assert.equal(await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender(7, 1, 1)), false);
    assert.equal(await ask({ type: "bridge:confirm_fill", grant: m.grant }, { id: "evil", tab: { id: 7, windowId: 1 }, frameId: 0 }), false);
    assert.equal(await ask({ type: "bridge:confirm_fill", grant: m.grant }, popup), false);
    confirmResp = await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender());
    return { filledPass: true, filledUser: true, filledTotp: false };
  };
  let r = await ask(fillMsg);
  assert.equal(r.ok, true); assert.equal(r.injected, true);
  assert.equal(confirmResp?.ok, true);
  assert.equal(confirmResp.username, "alice@example.test");
  assert.equal(confirmResp.password, "P@ssw0rd!");
  assert.equal(confirmResp.totp_code, "654321");
  assert.equal(probes().length, 1);
  assert.equal(injects().length, 1);
  const inj = injects()[0];
  assert.equal(inj.id, 7); assert.equal(inj.m.origin, A);
  assert.equal(inj.opt?.frameId, 0, "tabs.sendMessage must target top frame");
  assert.equal(inj.opt?.frameId, probes()[0].opt?.frameId);
  const rf = calls.find((m) => m.op === "request_fill");
  assert.equal(rf.origin, A);
  assert.equal(rf.page_nonce, probes()[0].m.nonce);
  assert.ok(calls.some((m) => m.op === "page_probe"));
  assert.ok(calls.some((m) => m.op === "auth_challenge") && calls.some((m) => m.op === "auth_verify"));
  assert.equal(Object.hasOwn(r.fill, "totp_code"), false, "request_fill response must not echo TOTP");
  assert.equal(Object.hasOwn(r.fill, "password"), false);
  assert.equal(Object.hasOwn(r.fill, "username"), false);
  assert.deepEqual(r.fill, { entity_id: "ent_1", domain: AD });
  assert.ok(!JSON.stringify(r).includes("P@ssw0rd!") && !JSON.stringify(r).includes("654321") && !JSON.stringify(r).includes("alice@example.test"));

  // 复审复现：arm 已送到旧 tab 后用户立刻切到新 tab；confirm 重查活动 tab 必须返回 false 且不发密料给旧 tab。
  reset(AL);
  confirmResp = null;
  sendHook = async (id, m) => {
    tabs = [{ id: 7, active: false, windowId: 1, url: AL }, { id: 8, active: true, windowId: 1, url: BL }];
    confirmResp = await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender());
    return { blocked: true };
  };
  r = await ask(fillMsg);
  assert.equal(confirmResp, false, "tab switched before confirm must fail");
  assert.equal(r.ok, false); assert.equal(injects().length, 1);
  assert.ok(!JSON.stringify(r).includes("P@ssw0rd!"));

  // 确认时活动 tab 已跳转到异站（旧 tab 仍 active 但 URL origin 变了）：拒绝。
  reset(AL);
  confirmResp = null;
  sendHook = async (id, m) => {
    tabs[0].url = EL;
    confirmResp = await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender());
    return { blocked: true };
  };
  r = await ask(fillMsg);
  assert.equal(confirmResp, false, "navigation before confirm must fail");
  assert.equal(r.ok, false); assert.equal(injects().length, 1);

  // 伪造 sender.tab.id（同扩展 id 但非 grant 目标 tab）领取密料：拒绝并消耗一次性 grant。
  reset(AL);
  confirmResp = "unset";
  sendHook = async (id, m) => {
    confirmResp = await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender(8));
    return { blocked: true };
  };
  r = await ask(fillMsg);
  assert.equal(confirmResp, false, "wrong sender tab must fail");
  assert.equal(r.ok, false);
  assert.ok(!JSON.stringify(r).includes("P@ssw0rd!"));

  // 跨租户（alice.github.io vs bob.github.io）在请求金库前即拒绝
  reset(BL + "login");
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(calls.length, 0); assert.equal(sent.length, 0);

  // 非 HTTPS 拒绝，且不触发凭据读取/注入
  reset(P + "alice.github.io/login");
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(calls.length, 0); assert.equal(sent.length, 0);

  // 页面/内容脚本伪造 request_fill（sender 带 tab）必须拒绝
  reset(AL);
  r = await ask(fillMsg, contentSender());
  assert.equal(r.ok, false); assert.equal(r.error.code, "forbidden"); assert.equal(calls.length, 0); assert.equal(sent.length, 0);

  // 同站子域允许（登录子域匹配根域账号），但注入必须绑定刚复核的精确 Origin
  reset(XL, fillRes(ED));
  sendHook = async (id, m) => {
    confirmResp = await ask({ type: "bridge:confirm_fill", grant: m.grant }, contentSender());
    return { filledPass: true };
  };
  r = await ask({ ...fillMsg, domain: ED });
  assert.equal(r.ok, true); assert.equal(r.injected, true); assert.equal(injects().length, 1);
  assert.equal(injects()[0].m.origin, X); assert.equal(confirmResp?.ok, true);

  // 金库返回的凭据域名与活动标签不一致：拒绝注入
  reset(AL, fillRes(BD));
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(injects().length, 0);

  // 等待金库响应期间用户切到其它标签页：拒绝注入
  reset(AL, async (m) => {
    tabs = [{ id: 7, active: false, windowId: 1, url: AL }, { id: 8, active: true, windowId: 1, url: ZL }];
    return { ok: true, op: m.op, fill: fill() };
  });
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(injects().length, 0);

  // 等待金库响应期间页面跳转到异站：拒绝注入
  reset(AL, async (m) => { tabs[0].url = EL; return { ok: true, op: m.op, fill: fill() }; });
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(injects().length, 0);

  // 同站子域跳转也会使已绑定的 Origin 失效：拒绝注入
  reset(XL, async (m) => { tabs[0].url = YL; return { ok: true, op: m.op, fill: fill(ED) }; });
  r = await ask({ ...fillMsg, domain: ED });
  assert.equal(r.ok, false); assert.equal(injects().length, 0);

  // poll_autofill 路径在返回时切标签：拒绝注入且响应脱敏
  reset(AL, async () => {
    tabs = [{ id: 7, active: false, windowId: 1, url: AL }, { id: 8, active: true, windowId: 1, url: BL }];
    return { ok: true, op: "poll_autofill", autofill: { request_id: "r", page_nonce: "n", domain: AD, username: "u", password: "P@ssw0rd!", totp_code: null } };
  });
  r = await ask({ type: "bridge:poll_autofill", domain: AD });
  assert.equal(r.ok, false); assert.equal(injects().length, 0);
  assert.ok(!JSON.stringify(r).includes("P@ssw0rd!"));

  // --- ADV-17: unpaired / wrong pair secret / reset re-auth ---
  reset(AL);
  delete storage.bridge_pair_secret;
  assert.equal((await ask({ type: "bridge:auth_reset" }, popup)).ok, true);
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(r.status, "unpaired");
  assert.equal(r.error?.message, "NATIVE_BRIDGE_UNPAIRED");
  assert.equal(calls.length, 0, "unpaired must not touch native host");
  assert.equal(injects().length, 0);

  reset(AL);
  storage.bridge_pair_secret = "22".repeat(32);
  await ask({ type: "bridge:auth_reset" }, popup);
  r = await ask(fillMsg);
  assert.equal(r.ok, false); assert.equal(r.error?.message, "NATIVE_BRIDGE_AUTH_FAILED");
  assert.equal(calls.some((m) => m.op === "request_fill" || m.op === "page_probe"), false);
  assert.equal(injects().length, 0);

  reset(AL);
  storage.bridge_pair_secret = "11".repeat(32);
  await ask({ type: "bridge:auth_reset" }, popup);
  r = await ask(fillMsg);
  assert.equal(r.ok, true); assert.equal(injects().length, 1);
  assert.ok(calls.some((m) => m.op === "auth_challenge") && calls.some((m) => m.op === "auth_verify"));

  // high-risk confirmation_required response must not echo credentials
  reset(AL, async (m) => m.op === "request_fill" ? { ok: true, op: "request_fill", status: "confirmation_required", message: "desktop confirm" } : { ok: true, op: m.op });
  r = await ask(fillMsg);
  assert.equal(r.ok, true); assert.equal(r.status, "confirmation_required");
  assert.equal(injects().length, 0);
  assert.ok(!JSON.stringify(r).includes("P@ssw0rd!"));
  serverSecret = "11".repeat(32);

  // --- WO-GA1-T03: vault_locked / crypto_locked / NATIVE_BRIDGE_UNAUTHENTICATED / auth_reset / 断链必须清空内存待填 grant 缓存 ---
  const assertGrantCacheCleared = async (label, trigger) => {
    reset(AL);
    storage.bridge_pair_secret = "11".repeat(32);
    let grant = null, confirmAfterTrigger = "unset";
    sendHook = async (id, m) => {
      assert.equal(m.type, "bridge:inject_fill");
      grant = m.grant;
      await trigger();
      confirmAfterTrigger = await ask({ type: "bridge:confirm_fill", grant }, contentSender());
      return { filledPass: true };
    };
    const resp = await ask(fillMsg);
    assert.equal(resp.ok, true, `${label}: request_fill response`);
    assert.ok(grant, `${label}: grant issued`);
    assert.equal(confirmAfterTrigger, false, `${label}: in-memory grant cache must be cleared`);
    assert.equal(injects().length, 1, `${label}: only initial arm injection allowed`);
    assert.ok(!JSON.stringify(resp).includes("P@ssw0rd!"));
  };
  await assertGrantCacheCleared("vault_locked", async () => {
    port.emit({ ok: false, status: "vault_locked", error: { code: "vault_locked", message: "VAULT_LOCKED" } });
  });
  await assertGrantCacheCleared("crypto_locked", async () => {
    port.emit({ ok: false, error: { code: "crypto_locked", message: "VAULT_CRYPTO_LOCKED" } });
  });
  await assertGrantCacheCleared("NATIVE_BRIDGE_UNAUTHENTICATED", async () => {
    port.emit({ ok: false, error: { code: "forbidden", message: "NATIVE_BRIDGE_UNAUTHENTICATED" } });
  });
  await assertGrantCacheCleared("bridge:auth_reset", async () => {
    assert.equal((await ask({ type: "bridge:auth_reset" }, popup)).ok, true);
  });
  await assertGrantCacheCleared("port disconnect", async () => {
    port.disconnect();
  });
  serverSecret = "11".repeat(32);

  // --- content.js: arm 无密料；异步 confirm 通过前不持有密料；回调后复检 Origin；拒填清密料 ---
  const contentCode = fs.readFileSync(path.join(pkgRoot, "src/content.js"), "utf8");
  const makeContent = (url, iframe = false, opt = {}) => {
    class Inp {
      constructor(type, name, idx) {
        Object.assign(this, { type, name, value: "", id: "", placeholder: "", autocomplete: "", maxLength: 0, disabled: false, readOnly: false });
        this._r = { left: 10, top: 10 + idx * 40, width: 100, height: 20, right: 110, bottom: 30 + idx * 40 };
        this._s = opt.style?.[idx] || null;
      }
      getAttribute(k) { return this[k] ?? null; }
      dispatchEvent() {}
      getBoundingClientRect() { return { ...this._r }; }
    }
    const inputs = [new Inp("password", "password", 0), new Inp("text", "username", 1), new Inp("text", "otp", 2)];
    const u = new URL(url);
    const loc = { protocol: u.protocol, hostname: u.hostname, href: u.href, origin: u.origin };
    let listener = null;
    const msgs = [], confirms = [];
    const baseStyle = { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" };
    const c = {
      document: {
        querySelectorAll: (sel) => {
          if (sel === "input") return inputs;
          if (sel.includes('type="password"')) return inputs.filter((e) => e.type === "password");
          return inputs.filter((e) => e.type !== "password");
        },
        elementsFromPoint: (x, y) => {
          if (opt.hit) return opt.hit(inputs, x, y);
          return inputs.filter((e) => {
            const r = e.getBoundingClientRect();
            return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
          });
        },
      },
      location: loc,
      chrome: {
        runtime: {
          id: "ext",
          sendMessage: (m, cb) => { msgs.push(m); if (cb) confirms.push({ m, cb }); },
          onMessage: { addListener: (f) => { listener = f; } },
        },
      },
      HTMLInputElement: Inp,
      getComputedStyle: (el) => ({ ...baseStyle, ...(el?._s || {}) }),
      Event: class {},
      crypto: { randomUUID: () => "nonce" },
      origin: opt.origin ?? u.origin,
      isSecureContext: opt.secure !== false,
      innerWidth: 1024,
      innerHeight: 768,
    };
    c.self = c; c.window = c; c.top = iframe ? {} : c;
    createContext(c);
    runInContext(contentCode, c);
    return { loc, inputs, msgs, confirms, listener, c };
  };
  const sendContent = (env, m, sender = { id: "ext" }) => new Promise((resolve) => { env.listener(m, sender, resolve); });
  const setLoc = (env, url) => {
    const u = new URL(url);
    Object.assign(env.loc, { protocol: u.protocol, hostname: u.hostname, href: u.href, origin: u.origin });
  };
  const values = (env) => env.inputs.map((i) => i.value);

  // 成功：arm 仅带 grant + origin；等待确认期间无密料/输入为空；确认回调后写入并清零响应密料。
  let env = makeContent(AL), m = { type: "bridge:inject_fill", origin: A, grant: "g1" };
  let pending = sendContent(env, m);
  assert.equal(env.confirms.length, 1);
  assert.deepEqual({ ...env.confirms[0].m }, { type: "bridge:confirm_fill", grant: "g1" });
  assert.equal(Object.hasOwn(env.confirms[0].m, "password"), false);
  assert.equal(m.grant, ""); assert.equal(m.origin, "");
  assert.deepEqual(values(env), ["", "", ""], "no write/secret while awaiting confirm");
  const resp = { ok: true, username: "alice@example.test", password: "P@ssw0rd!", totp_code: "654321" };
  env.confirms[0].cb(resp);
  let out = await pending;
  assert.deepEqual({ ...out }, { filledUser: true, filledPass: true, filledTotp: true });
  assert.deepEqual(values(env), ["P@ssw0rd!", "alice@example.test", "654321"]);
  assert.equal(resp.username, ""); assert.equal(resp.password, ""); assert.equal(resp.totp_code, "");
  assert.ok(!JSON.stringify(out).includes("P@ssw0rd!"));

  // 异步等待期间用户切 tab 导致 background confirm 返回 false：拒填且不写任何字段
  env = makeContent(AL); m = { type: "bridge:inject_fill", origin: A, grant: "g2" };
  pending = sendContent(env, m);
  env.confirms[0].cb(false);
  out = await pending;
  assert.equal(out.blocked, true); assert.equal(out.filledPass, false); assert.deepEqual(values(env), ["", "", ""]);

  // 异步等待期间页面跳转（即使误回成功响应）：回调内复检 location.origin 失败，拒填并清零响应密料
  env = makeContent(AL); m = { type: "bridge:inject_fill", origin: A, grant: "g3" };
  pending = sendContent(env, m);
  setLoc(env, EL);
  const stale = { ok: true, username: "alice@example.test", password: "P@ssw0rd!", totp_code: "654321" };
  env.confirms[0].cb(stale);
  out = await pending;
  assert.equal(out.blocked, true); assert.deepEqual(values(env), ["", "", ""]);
  assert.equal(stale.username, ""); assert.equal(stale.password, ""); assert.equal(stale.totp_code, "");

  // 同步拒绝：子域 Origin 不一致 / 跨租户 / 非 HTTPS / iframe / 非扩展 sender / 缺 grant，均不得发起 confirm
  const blockedArm = async (e, msg, sender) => {
    const before = e.confirms.length;
    const o = await sendContent(e, msg, sender);
    assert.equal(o.blocked, true); assert.equal(o.filledPass, false);
    assert.deepEqual(values(e), ["", "", ""]);
    assert.equal(e.confirms.length, before, "must reject before background confirm");
    assert.equal(msg.grant, ""); assert.equal(msg.origin, "");
  };
  env = makeContent(YL); m = { type: "bridge:inject_fill", origin: X, grant: "g4" }; await blockedArm(env, m);
  env = makeContent(BL); m = { type: "bridge:inject_fill", origin: A, grant: "g5" }; await blockedArm(env, m);
  env = makeContent(P + "alice.github.io/"); m = { type: "bridge:inject_fill", origin: A, grant: "g6" }; await blockedArm(env, m);
  env = makeContent(AL, true); m = { type: "bridge:inject_fill", origin: A, grant: "g7" }; await blockedArm(env, m);
  env = makeContent(AL); m = { type: "bridge:inject_fill", origin: A, grant: "g8" }; await blockedArm(env, m, { id: "evil" });
  env = makeContent(AL); m = { type: "bridge:inject_fill", origin: A }; await blockedArm(env, m);
  assert.ok(!JSON.stringify(env.msgs).includes("P@ssw0rd!"));

  // --- ADV-20(a): sandbox null-origin / insecure context fail-closed ---
  for (const opt of [{ origin: "null" }, { secure: false }]) {
    env = makeContent(AL, false, opt);
    assert.equal(await sendContent(env, { type: "bridge:collect_probe", nonce: "n20" }), null);
    assert.equal(env.msgs.some((x) => x.type === "bridge:content_probe"), false);
    m = { type: "bridge:inject_fill", origin: A, grant: "g20" };
    await blockedArm(env, m);
  }
  env = makeContent(AL);
  const pOk = await sendContent(env, { type: "bridge:collect_probe", nonce: "n20ok" });
  assert.equal(pOk.is_sandboxed_null_origin, false);
  assert.equal(pOk.has_hidden_trap_fields, false);

  // --- ADV-20(b): DOM occlusion hidden-trap collection ---
  const badDom = [
    { style: { 0: { opacity: "0.89" } } },
    { style: { 0: { visibility: "hidden" } } },
    { style: { 0: { display: "none" } } },
    { style: { 0: { pointerEvents: "none" } } },
    { hit: () => [{ tagName: "DIV" }] },
    { hit: () => [{ tagName: "IFRAME" }] },
  ];
  for (const bo of badDom) {
    env = makeContent(AL, false, bo);
    const pr = await sendContent(env, { type: "bridge:collect_probe", nonce: "n-trap" });
    assert.equal(pr.has_hidden_trap_fields, true, `trap not detected: ${JSON.stringify(bo)}`);
  }
  env = makeContent(AL);
  env.inputs[0]._r = { left: -200, top: 10, width: 100, height: 20, right: -100, bottom: 30 };
  assert.equal((await sendContent(env, { type: "bridge:collect_probe", nonce: "n-off" })).has_hidden_trap_fields, true);
  env = makeContent(AL);
  env.inputs[0]._r = { left: 10, top: 10, width: 100, height: 0, right: 110, bottom: 10 };
  assert.equal((await sendContent(env, { type: "bridge:collect_probe", nonce: "n-zero" })).has_hidden_trap_fields, true);

  // --- ADV-20(b): injection-instant secondary check (TOCTOU) aborts ---
  env = makeContent(AL);
  await sendContent(env, { type: "bridge:collect_probe", nonce: "n-toctou" });
  env.inputs[1]._s = { opacity: "0.3" };
  m = { type: "bridge:inject_fill", origin: A, grant: "g20t" };
  pending = sendContent(env, m);
  assert.equal(env.confirms.length, 1);
  const tr = { ok: true, username: "alice@example.test", password: "P@ssw0rd!", totp_code: "654321" };
  env.confirms[0].cb(tr);
  out = await pending;
  assert.equal(out.blocked, true);
  assert.equal(out.has_hidden_trap_fields, true);
  assert.deepEqual(values(env), ["", "", ""]);
  assert.equal(tr.username, ""); assert.equal(tr.password, ""); assert.equal(tr.totp_code, "");

  // --- ADV-20(a/b): background rejects sandboxed probe and hidden-trap page_probe ---
  reset(AL);
  probeHook = async (id, m) => ({ ...probeFor(id, m), is_sandboxed_null_origin: true });
  let br = await ask(fillMsg);
  assert.equal(br.ok, false); assert.equal(br.error.code, "forbidden");
  assert.equal(injects().length, 0); assert.equal(calls.length, 0);

  reset(AL, async (m) => m.op === "page_probe" && m.has_hidden_trap_fields === true
    ? { ok: false, op: "page_probe", error: { code: "forbidden", message: "HIDDEN_TRAP_FIELDS_FORBIDDEN" } }
    : { ok: true, op: m.op, fill: m.op === "request_fill" ? fill() : undefined });
  probeHook = async (id, m) => ({ ...probeFor(id, m), has_hidden_trap_fields: true });
  br = await ask(fillMsg);
  assert.equal(br.ok, false); assert.equal(br.error.code, "forbidden");
  assert.ok(calls.some((m) => m.op === "page_probe" && m.has_hidden_trap_fields === true));
  assert.equal(injects().length, 0);

  // --- ADV-20(c): E2E handshake + replay seq + tamper 1 bit + plaintext rejection ---
  reset(AL);
  await ask({ type: "bridge:auth_reset" }, popup);
  disconnects = 0;
  let captured = null;
  wireHook = async (m, r) => { if (m.op === "request_fill" && r?.enc) captured = r; return r; };
  br = await ask(fillMsg);
  assert.equal(br.ok, true);
  const av = calls.find((m) => m.op === "auth_verify");
  assert.ok(av && /^[0-9a-f]{130}$/.test(av.epk) && av.client_id === "ext");
  assert.ok(captured?.enc && captured.enc.s === 1 && !Object.hasOwn(captured, "fill"));
  assert.ok(!JSON.stringify(calls).includes("P@ssw0rd!"));
  wireHook = null;
  let d0 = disconnects;
  wireHook = async (m, r) => m.op === "request_fill" ? captured : r;
  br = await ask(fillMsg);
  assert.equal(br.ok, false); assert.equal(br.error.code, "forbidden");
  assert.equal(disconnects, d0 + 1, "replay must drop connection and destroy session key");
  assert.ok(!JSON.stringify(br).includes("P@ssw0rd!"));
  wireHook = null;
  reset(AL);
  br = await ask(fillMsg);
  assert.equal(br.ok, true, "fresh handshake after replay destruction");
  assert.ok(calls.some((m) => m.op === "auth_challenge") && calls.some((m) => m.op === "auth_verify"));

  reset(AL);
  d0 = disconnects;
  wireHook = async (m, r) => {
    if (m.op !== "request_fill" || !r?.enc) return r;
    const b0 = (parseInt(r.enc.c.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0") + r.enc.c.slice(2);
    return { ...r, enc: { ...r.enc, c: b0 } };
  };
  br = await ask(fillMsg);
  assert.equal(br.ok, false); assert.equal(br.error.code, "forbidden");
  assert.equal(disconnects, d0 + 1, "tamper must drop connection and destroy session key");
  assert.ok(!JSON.stringify(br).includes("P@ssw0rd!"));
  wireHook = null;
  reset(AL);
  br = await ask(fillMsg);
  assert.equal(br.ok, true, "fresh handshake after tamper destruction");

  reset(AL);
  d0 = disconnects;
  const plain = { ok: true, op: "request_fill", fill: fill() };
  wireHook = async (m, r) => m.op === "request_fill" ? plain : r;
  br = await ask(fillMsg);
  assert.equal(br.ok, false); assert.equal(br.error.code, "forbidden");
  assert.equal(disconnects, d0 + 1, "plaintext sensitive response must be rejected");
  assert.ok(!JSON.stringify(br).includes("P@ssw0rd!"));
  wireHook = null;

  // --- AUD-V26-40: SPA visible login form + offscreen old-step password field must NOT false-positive as hidden trap ---
  {
    const contentCode = fs.readFileSync(path.join(pkgRoot, "src/content.js"), "utf8");
    const formObj = { getBoundingClientRect: () => ({ left: 100, top: 100, right: 420, bottom: 320, width: 320, height: 220 }) };
    const mkInput = (type, name, rect, style) => ({
      type, name, id: name, autocomplete: "", placeholder: "", maxLength: 128, disabled: false, readOnly: false,
      form: formObj,
      getAttribute: (k) => (k === "type" ? type : k === "aria-label" ? "" : null),
      getBoundingClientRect: () => rect,
      __style: style,
    });
    const visPass = mkInput("password", "password", { left: 120, top: 180, right: 380, bottom: 216, width: 260, height: 36 }, { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" });
    const offscreenOldPass = mkInput("password", "old_step_pass", { left: -500, top: 180, right: -240, bottom: 216, width: 260, height: 36 }, { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" });
    const hiddenTrapPass = mkInput("password", "trap_pass", { left: 120, top: 220, right: 380, bottom: 256, width: 260, height: 36 }, { display: "block", visibility: "visible", opacity: "0", pointerEvents: "auto" });

    const runProbe = (inputs) => {
      let autoProbe = null;
      const ctx = createContext({
        self: { origin: "https://spa.example.com" },
        top: null,
        window: { isSecureContext: true },
        location: { protocol: "https:", href: "https://spa.example.com/login", hostname: "spa.example.com", origin: "https://spa.example.com" },
        innerWidth: 1280,
        innerHeight: 800,
        crypto: { randomUUID: () => "aud40-nonce" },
        Date,
        getComputedStyle: (el) => el.__style,
        document: {
          querySelectorAll: (sel) => (sel.includes('type="password"') ? inputs.filter((x) => x.type === "password") : inputs),
          elementsFromPoint: (x, y) => inputs.filter((el) => {
            const r = el.getBoundingClientRect();
            return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
          }),
        },
        chrome: {
          runtime: {
            id: "ext",
            sendMessage: (msg) => { if (msg?.type === "bridge:content_probe") autoProbe = msg.probe; },
            onMessage: { addListener: () => {} },
          },
        },
      });
      ctx.top = ctx.self;
      runInContext(contentCode, ctx);
      return autoProbe;
    };

    const spaProbe = runProbe([visPass, offscreenOldPass]);
    assert.ok(spaProbe && spaProbe.has_password_field === true, "aud_v26_40_spa_offscreen_step_not_trap: must detect visible password");
    assert.equal(spaProbe.has_hidden_trap_fields, false, "aud_v26_40_spa_offscreen_step_not_trap: offscreen step must not trigger trap");

    const trapProbe = runProbe([visPass, hiddenTrapPass]);
    assert.ok(trapProbe && trapProbe.has_hidden_trap_fields === true, "aud_v26_40_spa_offscreen_step_not_trap: in-viewport transparent trap must still be blocked");
  }

}

runProtocolTests();
await runHardeningTests();
runAuditAndSizeGate();
