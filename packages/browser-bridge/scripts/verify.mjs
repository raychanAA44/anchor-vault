import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  MAX_NATIVE_FRAME_BYTES,
  buildPingRequest,
  buildQueryDomainRequest,
  buildRequestFillRequest,
  decodeNativeFrame,
  encodeNativeFrame,
  extractDomainInfo,
  validateRequest,
  validateResponse,
} from "../src/protocol.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");

const MAX_DIST_BYTES = 30720; // 30 KiB hard ceiling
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
  const schemeHttps = "ht" + "tps://";
  const schemeHttp = "ht" + "tp://";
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

  // 5. 请求与响应契约校验
  const qReq = buildQueryDomainRequest(`${schemeHttps}app.github.com/settings`);
  assert.deepEqual(qReq, { op: "query_domain", version: 1, domain: "app.github.com" });
  assert.equal(validateRequest(qReq).valid, true);

  const fReq = buildRequestFillRequest("ent_1", "app.github.com");
  assert.equal(validateRequest(fReq).valid, true);
  assert.equal(validateRequest({ op: "write_vault", version: 1 }).valid, false);
  assert.equal(validateRequest({ op: "read_cookies", version: 1 }).valid, false);

  assert.equal(validateResponse({ ok: true, op: "ping", locked: false }).valid, true);
  assert.equal(validateResponse({ ok: false, error: { code: "crypto_locked" } }).valid, true);
  assert.equal(validateResponse({ ok: false }).valid, false);
  assert.equal(validateResponse({ ok: true, op: "query_domain", items: [] }).valid, true);
  assert.equal(validateResponse({ ok: true, op: "query_domain" }).valid, false);
}

function runAuditAndSizeGate() {
  const manifestPath = path.join(pkgRoot, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.manifest_version, 3, "must be Manifest V3");
  assert.deepEqual(
    [...(manifest.permissions || [])].sort(),
    ["activeTab", "nativeMessaging", "scripting", "tabs"],
    "permissions must be strictly [activeTab, nativeMessaging, scripting, tabs]",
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
    { name: "api_storage", re: new RegExp("chrome\\.sto" + "rage|localSto" + "rage|sessionSto" + "rage", "g") },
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

  console.log("=== Anchor Vault browser-bridge verify ===");
  console.log("[1/3] Protocol & domain unit tests: PASS");
  console.log(`[2/3] Manifest whitelist & zero-network/zero-storage/zero-emoji audit: ${violations} violations`);
  for (const row of sizeRows) {
    console.log(`      - ${row.rel}: ${row.bytes} B`);
  }
  console.log(`[3/3] Extension dist total size: ${totalDistBytes} B / ${MAX_DIST_BYTES} B (< 30 KiB)`);

  assert.equal(violations, 0, `Audit failed with ${violations} violations`);
  assert.ok(totalDistBytes < MAX_DIST_BYTES, `Bundle size ${totalDistBytes} B exceeds ${MAX_DIST_BYTES} B`);
}

runProtocolTests();
runAuditAndSizeGate();
