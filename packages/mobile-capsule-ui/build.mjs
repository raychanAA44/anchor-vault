import { readFileSync, writeFileSync, mkdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));
const srcJs = join(here, 'src', 'main.js');
const srcCss = join(here, 'src', 'styles.css');
const outDir = join(here, 'dist');
const outHtml = join(outDir, 'capsule-shell.html');
const outMeta = join(outDir, 'capsule-shell.meta.json');

function sha256b64(bytes) {
  return createHash('sha256').update(bytes).digest('base64');
}
function fail(msg) {
  console.error('[capsule-build] FAIL: ' + msg);
  process.exit(1);
}

const jsRes = await esbuild.build({
  entryPoints: [srcJs],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2018'],
  write: false,
  logLevel: 'silent'
});
if (!jsRes.outputFiles || jsRes.outputFiles.length !== 1) fail('esbuild js produced unexpected output');
const jsBytes = Buffer.from(jsRes.outputFiles[0].contents);
const jsText = jsBytes.toString('utf8');

const cssSrc = readFileSync(srcCss, 'utf8');
const cssRes = await esbuild.transform(cssSrc, { loader: 'css', minify: true, logLevel: 'silent' });
const cssText = cssRes.code.trim() + '\n';
const cssBytes = Buffer.from(cssText, 'utf8');

const scriptHash = sha256b64(jsBytes);
const styleHash = sha256b64(cssBytes);

const csp = "default-src 'none'; script-src 'sha256-" + scriptHash + "'; style-src 'sha256-" + styleHash + "'; img-src 'none'; connect-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none'";

const html =
  '<!DOCTYPE html>\n' +
  '<html lang="zh-CN" data-theme="dark">\n' +
  '<head>\n' +
  '<meta charset="utf-8">\n' +
  '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
  '<meta http-equiv="Content-Security-Policy" content="' + csp + '">\n' +
  '<title>Anchor Vault Offline Capsule</title>\n' +
  '<style>' + cssText + '</style>\n' +
  '</head>\n' +
  '<body>\n' +
  '<div class="av-wrap">\n' +
  '<header class="av-topbar"><h1 id="av-title">Anchor Vault</h1><span class="av-count" id="av-count"></span>' +
  '<button class="av-btn" id="av-theme-btn" type="button">light theme</button>' +
  '<button class="av-btn" id="av-lock-btn" type="button">lock</button></header>\n' +
  '<div id="av-lock-view"><div class="av-lock"><h2>Offline capsule</h2>' +
  '<p class="av-hint">Single file, zero network. Enter passphrase to decrypt locally.</p>' +
  '<div class="av-row"><input class="av-input" id="av-passphrase" type="password" placeholder="passphrase" aria-label="passphrase" autocomplete="off">' +
  '<button class="av-btn" id="av-show-btn" type="button">show</button></div>' +
  '<div class="av-row av-row-gap"><button class="av-btn" id="av-unlock-btn" type="button">unlock offline capsule</button></div>' +
  '<div class="av-status" id="av-status" role="status"></div></div></div>\n' +
  '<div id="av-vault-view" hidden><div class="av-toolbar"><input class="av-search" id="av-search" type="search" placeholder="search title / subtitle / group" aria-label="search"></div>' +
  '<div id="av-items"></div></div>\n' +
  '<footer class="av-bottom">anchor-vault offline capsule v1 / zero outbound / file only</footer>\n' +
  '</div>\n' +
  '<script id="av-capsule-payload" type="application/json">__AV_CAPSULE_PAYLOAD__</script>\n' +
  '<script>' + jsText + '</script>\n' +
  '</body>\n' +
  '</html>\n';

mkdirSync(outDir, { recursive: true });
writeFileSync(outHtml, html, 'utf8');

const shellBytes = statSync(outHtml).size;
const meta = {
  shell_bytes: shellBytes,
  script_sha256: 'sha256-' + scriptHash,
  style_sha256: 'sha256-' + styleHash,
  built_at: new Date().toISOString()
};
writeFileSync(outMeta, JSON.stringify(meta, null, 2) + '\n', 'utf8');

// ---- assertions ----
function hasWord(hay, word) {
  return new RegExp('\\b' + word + '\\b').test(hay);
}
const once = html.split('__AV_CAPSULE_PAYLOAD__').length - 1;
if (once !== 1) fail('payload placeholder must appear exactly once, got ' + once);
if (shellBytes >= 90000) fail('shell_bytes ' + shellBytes + ' exceeds 90000');
if (html.includes('unsafe-inline')) fail('html must not contain unsafe-inline');
if (hasWord(jsText, 'innerHTML') || hasWord(html.split('<script>').pop(), 'innerHTML')) fail('bundle must not contain innerHTML');
if (jsText.includes('outerHTML')) fail('bundle must not contain outerHTML');
if (jsText.includes('insertAdjacentHTML')) fail('bundle must not contain insertAdjacentHTML');
if (jsText.includes('crypto.subtle') || jsText.includes('crypto . subtle')) fail('bundle must not contain crypto.subtle');
if (/\bnew\s+Function\b/.test(jsText)) fail('bundle must not contain new Function');
if (/\beval\s*\(/.test(jsText)) fail('bundle must not contain eval');
if (jsText.includes('document.write')) fail('bundle must not contain document.write');
if (jsText.includes('XMLHttpRequest')) fail('bundle must not contain XMLHttpRequest');
if (/\bWebSocket\b/.test(jsText)) fail('bundle must not contain WebSocket');
if (/\bfetch\s*\(/.test(jsText)) fail('bundle must not contain fetch');
if (/https?:\/\//.test(jsText)) fail('bundle must not contain external URL');

console.log('[capsule-build] OK shell_bytes=' + shellBytes + ' script=' + meta.script_sha256.slice(0, 20) + '... style=' + meta.style_sha256.slice(0, 20) + '...');
