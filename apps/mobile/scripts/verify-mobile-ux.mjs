#!/usr/bin/env node
/**
 * WO-UX-M2-01 · 移动端轻量静态 UX 门禁（零依赖 Node ESM）
 * 校验视口无障碍、M05 光学校准、overflow-x: clip、模糊白名单、P0 CVV 条件挂载与 DetentSheet v2 底线。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mobileRoot = path.resolve(__dirname, "..");
const srcRoot = path.join(mobileRoot, "src");

const failures = [];
function check(condition, message) {
  if (!condition) failures.push(message);
}

function read(rel) {
  return fs.readFileSync(path.join(mobileRoot, rel), "utf8");
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function stripComments(text, ext) {
  let out = text.replace(/<!--[\s\S]*?-->/g, "");
  out = out.replace(/\/\*[\s\S]*?\*\//g, "");
  if (ext !== ".css") {
    out = out.replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
  }
  return out;
}

// 1. index.html 视口：允许缩放 + Android interactive-widget 原生收缩
const indexHtml = read("index.html");
check(
  /interactive-widget=resizes-content/i.test(indexHtml),
  "index.html: 缺少 interactive-widget=resizes-content",
);
check(!/user-scalable\s*=\s*no/i.test(indexHtml), "index.html: 仍存在 user-scalable=no");
check(!/maximum-scale\s*=\s*1(?:\.0+)?\b/i.test(indexHtml), "index.html: 仍存在 maximum-scale=1");

// 2. tokens.css：M05 浅色底板、overflow-x: clip、四向安全区
const tokensCss = read("src/mobile/styles/tokens.css");
const tokensStripped = stripComments(tokensCss, ".css");
check(/#F2EFE9/i.test(tokensCss), "tokens.css: 缺少 M05 浅色底板 #F2EFE9");
check(/overflow-x\s*:\s*clip/.test(tokensStripped), "tokens.css: 缺少 overflow-x: clip");
check(
  !/overflow-x\s*:\s*hidden/.test(tokensStripped),
  "tokens.css: 仍存在 overflow-x: hidden",
);
for (const side of ["top", "bottom", "left", "right"]) {
  check(
    new RegExp(`safe-area-inset-${side}\\b`).test(tokensCss),
    `tokens.css: 缺少 safe-area-inset-${side}`,
  );
}

// 3. apps/mobile/src 全仓红线扫描
const srcFiles = walk(srcRoot);
let backdropCount = 0;
const backdropHits = [];
let localStorageCount = 0;
let fetchCount = 0;
let htmlDirectiveCount = 0;
let transitionAllCount = 0;
let svelteLegacyReactiveCount = 0;

for (const file of srcFiles) {
  const ext = path.extname(file);
  const raw = fs.readFileSync(file, "utf8");
  const stripped = stripComments(raw, ext);
  const rel = path.relative(mobileRoot, file).replaceAll("\\", "/");

  const backdropMatches = stripped.match(/backdrop-filter\s*:\s*([^;]+);/gi) ?? [];
  for (const decl of backdropMatches) {
    const value = decl.slice(decl.indexOf(":") + 1).replace(/;$/, "").trim();
    if (/^none\b/i.test(value)) continue;
    backdropCount += 1;
    backdropHits.push(rel);
  }

  if (/\blocalStorage\b/.test(stripped)) localStorageCount += 1;
  if (/\bfetch\s*\(/.test(stripped)) fetchCount += 1;
  if (raw.includes("{@html")) htmlDirectiveCount += 1;
  if (/transition\s*:\s*all\b/i.test(stripped)) transitionAllCount += 1;
  if (ext === ".svelte") {
    for (const line of raw.split(/\r?\n/)) {
      if (line.trimStart().startsWith("$:")) svelteLegacyReactiveCount += 1;
    }
  }
}

check(backdropCount <= 2, `apps/mobile/src: backdrop-filter 实装 ${backdropCount} 处 > 2 (${backdropHits.join(", ")})`);
check(localStorageCount === 0, `apps/mobile/src: 发现 ${localStorageCount} 处 localStorage`);
check(fetchCount === 0, `apps/mobile/src: 发现 ${fetchCount} 处 fetch(`);
check(htmlDirectiveCount === 0, `apps/mobile/src: 发现 ${htmlDirectiveCount} 处 {@html`);
check(transitionAllCount === 0, `apps/mobile/src: 发现 ${transitionAllCount} 处 transition: all`);
check(svelteLegacyReactiveCount === 0, `apps/mobile/src: 发现 ${svelteLegacyReactiveCount} 处 Svelte 4 $:`);

// 4. DetentSheet v2 底线
const detentSheet = read("src/mobile/primitives/DetentSheet.svelte");
check(!detentSheet.includes("sheet-enter"), "DetentSheet.svelte: 仍挂载 .sheet-enter 关键帧进场");
check(detentSheet.includes("visualViewport"), "DetentSheet.svelte: 缺少 visualViewport 键盘避让");
check(
  /SCROLL_TOP_GUARD_MS\s*=\s*100\b/.test(detentSheet) || /100\s*ms/i.test(detentSheet),
  "DetentSheet.svelte: 缺少 100ms 触顶保护",
);

// 5. ProfileAssetsSheet 单真源与 P0 CVV 条件挂载
const profileSheet = read("src/mobile/overview/ProfileAssetsSheet.svelte");
check(
  /import\s+WalletCardFan\s+from\s+["'][^"']*WalletCardFan\.svelte["']/.test(profileSheet),
  "ProfileAssetsSheet.svelte: 未导入 WalletCardFan",
);
check(
  /import\s+\{[^}]*\bSecretActionPill\b[^}]*\}\s+from\s+["']@anchor\/shared-ui["']/.test(profileSheet),
  "ProfileAssetsSheet.svelte: 未从 @anchor/shared-ui 导入 SecretActionPill",
);
check(
  !profileSheet.includes("flip-back"),
  "ProfileAssetsSheet.svelte: 仍存在未受条件挂载保护的 .flip-back 区块",
);

// 6. Wave M2 终态硬断言
let unicodeCheckCount = 0;
let selectCount = 0;
let overflowXHiddenCount = 0;
let touch44Count = 0;
let sub12FontCount = 0;
for (const file of srcFiles) {
  const raw = fs.readFileSync(file, "utf8");
  const stripped = stripComments(raw, path.extname(file));
  if (raw.includes("\u2713")) unicodeCheckCount += 1;
  if (new RegExp("<" + "select\\b", "i").test(stripped)) selectCount += 1;
  if (
    new RegExp("overflow-x\\s*:\\s*" + "hidden").test(stripped) ||
    new RegExp("\\boverflow-x-" + "hidden\\b").test(stripped)
  )
    overflowXHiddenCount += 1;
  if (/min-h-\[44px\]|h-\[44px\]|min-w-\[44px\]|min-height\s*:\s*44px/.test(stripped)) {
    touch44Count += 1;
  }
  const sub12Utility = stripped.match(/text-\[(?:[0-9]|1[01])(?:\.\d+)?px\]/g) ?? [];
  const sub12Css = stripped.match(/font-size\s*:\s*(?:[0-9]|1[01])(?:\.\d+)?px/gi) ?? [];
  sub12FontCount += sub12Utility.length + sub12Css.length;
}
check(unicodeCheckCount === 0, `apps/mobile/src: 发现 ${unicodeCheckCount} 处 Unicode \u2713`);
check(selectCount === 0, `apps/mobile/src: 发现 ${selectCount} 处 select 下拉框`);
check(overflowXHiddenCount === 0, `apps/mobile/src: 发现 ${overflowXHiddenCount} 处 overflow-x 禁用隐藏`);
check(touch44Count === 0, `apps/mobile/src: 发现 ${touch44Count} 处 44px 触控热区（须 >= 48px）`);
check(sub12FontCount === 0, `apps/mobile/src: 发现 ${sub12FontCount} 处 < 12px 微小字号`);

const sizeLimits = [
  ["src/mobile/register/MobileRegisterSheet.svelte", 14000],
  ["src/mobile/overview/AccountDetailSheet.svelte", 18000],
  ["src/mobile/shell/MobileOverlays.svelte", 8000],
];
for (const [rel, limit] of sizeLimits) {
  const bytes = fs.statSync(path.join(mobileRoot, rel)).size;
  check(bytes < limit, `${rel}: 体量 ${bytes} B 超过上限 ${limit} B`);
}

if (failures.length > 0) {
  console.error("verify-mobile-ux: FAIL");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log("verify-mobile-ux: PASS");
console.log(`  backdrop-filter implementations: ${backdropCount}/2`);
console.log(`  scanned files: ${srcFiles.length}`);
process.exit(0);
