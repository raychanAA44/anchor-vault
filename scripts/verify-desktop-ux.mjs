#!/usr/bin/env node
/**
 * WO-UX-D4-03 · 桌面端轻量静态 UX 门禁（零依赖 Node ESM）
 * 校验桌面宪法红线、Wave D4 视觉洁净、IME 守卫、原生 select 清零与四巨石体量硬帽。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const srcRoot = path.join(repoRoot, "src");
const sharedUxRoot = path.join(srcRoot, "lib", "shared-ux");

const failures = [];
function check(condition, message) {
  if (!condition) failures.push(message);
}

function walk(dir, out = []) {
  if (dir === sharedUxRoot) return out;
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

const relOf = (file) => path.relative(repoRoot, file).replaceAll("\\", "/");

const srcFiles = walk(srcRoot);
const codeFiles = srcFiles.filter((file) => /\.(svelte|ts|css)$/.test(file));

// 1. 桌面宪法红线扫描（src/ 排除 src/lib/shared-ux/，注释剥离后校验）
let backdropCount = 0;
let storageCount = 0;
let fetchCount = 0;
let htmlDirectiveCount = 0;
let transitionAllCount = 0;
let animatePulseCount = 0;
let legacyReactiveCount = 0;
let mutedVarCount = 0;
let checkMarkCount = 0;
let dashedViolations = 0;
const dashedHits = [];

for (const file of codeFiles) {
  const ext = path.extname(file);
  const raw = fs.readFileSync(file, "utf8");
  const stripped = stripComments(raw, ext);
  const rel = relOf(file);

  const backdropStripped = stripped.replace(/backdrop-filter\s*:\s*none\b[^;]*;?/gi, "");
  backdropCount += (backdropStripped.match(/backdrop-(?:filter|blur)/gi) ?? []).length;

  storageCount += (stripped.match(/\b(?:localStorage|sessionStorage)\b/g) ?? []).length;
  fetchCount += (stripped.match(/\bfetch\s*\(/g) ?? []).length;
  // .svelte 按原始文本扫描，.ts/.css 按注释剥离后扫描（避免文档注释误报）
  htmlDirectiveCount += ((ext === ".svelte" ? raw : stripped).match(/\{@html/g) ?? []).length;
  transitionAllCount += (stripped.match(/\btransition\s*:\s*all\b/gi) ?? []).length;
  animatePulseCount += (stripped.match(/animate-pulse/g) ?? []).length;
  mutedVarCount += (stripped.match(/var\(--muted\b/g) ?? []).length;

  if (ext === ".svelte") {
    for (const line of raw.split(/\r?\n/)) {
      if (line.trimStart().startsWith("$:")) legacyReactiveCount += 1;
    }
    checkMarkCount += (raw.match(/\u2713/g) ?? []).length;

    let dashedScan = stripped;
    if (rel === "src/App.svelte") {
      // 唯一拖拽激活白名单：仅 .av-drop-card 块内允许虚线边框
      dashedScan = dashedScan.replace(/\.av-drop-card\s*\{[^}]*\}/g, "");
    }
    const dashed = dashedScan.match(/border-dashed|border:[^;]*dashed/g) ?? [];
    if (dashed.length > 0) {
      dashedViolations += dashed.length;
      dashedHits.push(rel);
    }
  }
}

check(backdropCount === 0, `src: 发现 ${backdropCount} 处 backdrop-filter/backdrop-blur`);
check(storageCount === 0, `src: 发现 ${storageCount} 处 localStorage/sessionStorage`);
check(fetchCount === 0, `src: 发现 ${fetchCount} 处 fetch(`);
check(htmlDirectiveCount === 0, `src: 发现 ${htmlDirectiveCount} 处 {@html`);
check(transitionAllCount === 0, `src: 发现 ${transitionAllCount} 处 transition: all`);
check(animatePulseCount === 0, `src: 发现 ${animatePulseCount} 处 animate-pulse`);
check(legacyReactiveCount === 0, `src: 发现 ${legacyReactiveCount} 处 Svelte 4 $:`);
check(mutedVarCount === 0, `src: 发现 ${mutedVarCount} 处未定义 var(--muted)`);
check(checkMarkCount === 0, `src: .svelte 中发现 ${checkMarkCount} 处 Unicode ✓`);
check(
  dashedViolations === 0,
  `src: .svelte 中 .av-drop-card 之外发现 ${dashedViolations} 处虚线边框 (${dashedHits.join(", ")})`,
);

// 2. Wave D4 视觉洁净与交互守恒硬断言
const readCode = (rel) => {
  const full = path.join(repoRoot, rel);
  if (!fs.existsSync(full)) {
    failures.push(`${rel}: 文件不存在`);
    return "";
  }
  const raw = fs.readFileSync(full, "utf8");
  return stripComments(raw, path.extname(rel));
};

const viewVault = readCode("src/lib/components/ViewVault.svelte");
const rkTabsCount = (viewVault.match(/\.rk-tabs/g) ?? []).length;
check(rkTabsCount === 0, `ViewVault.svelte: 发现 ${rkTabsCount} 处 .rk-tabs 点击补丁回潮`);

const recoveryKit = readCode("src/lib/components/vault/RecoveryKitDrawer.svelte");
check(
  /\binitialTab\s*\??\s*:/.test(recoveryKit) && /\binitialTab\s*=/.test(recoveryKit),
  "RecoveryKitDrawer.svelte: 缺少显式 initialTab Prop",
);

const imeGuardedFiles = [
  "src/lib/components/cards/FlipCardFrame.svelte",
  "src/lib/components/CommandPalette.svelte",
  "src/lib/components/LockScreen.svelte",
  "src/lib/components/mcp/CodingShieldPanel.svelte",
  "src/lib/components/quick-access/QuickAccessApp.svelte",
  "src/lib/components/settings/SettingsSecurityTab.svelte",
  "src/lib/components/vault/TagPills.svelte",
  "src/lib/components/vault/VaultInlineEditor.svelte",
  "src/lib/components/vault/VaultLedgerView.svelte",
];
for (const rel of imeGuardedFiles) {
  const stripped = readCode(rel);
  check(
    /\b(?:isImeComposing|imeSafeEnter)\b/.test(stripped),
    `${rel}: 缺少 isImeComposing / imeSafeEnter IME 守卫`,
  );
}

const zeroSelectFiles = [
  "src/App.svelte",
  "src/lib/components/QuickAddModal.svelte",
  "src/lib/components/ImportWizard.svelte",
  "src/lib/components/mail/MailChannelDrawer.svelte",
  "src/lib/components/mail/MailMessagePreview.svelte",
  "src/lib/components/register/ProgressiveAssemblyForm.svelte",
  "src/lib/components/register/PlatformLaunchpad.svelte",
  "src/lib/components/mcp/McpHostPanel.svelte",
  "src/lib/components/mcp/AiProviderPanel.svelte",
  "src/lib/components/mcp/NetSandboxPanel.svelte",
  "src/lib/components/overview/EssentialCreatePopover.svelte",
  "src/lib/components/settings/SettingsR6PasskeyCxfSection.svelte",
  "src/lib/components/topbar/TravelShieldPopover.svelte",
  "src/lib/components/vault/SovereignResilienceTab.svelte",
  "src/lib/components/vault/SshWorkshopDrawer.svelte",
];
for (const rel of zeroSelectFiles) {
  const stripped = readCode(rel);
  const selectCount = (stripped.match(/<select\b/gi) ?? []).length;
  check(selectCount === 0, `${rel}: 发现 ${selectCount} 处原生 <select>`);
}

// 2b. M00 光学微光与遮罩渐变白名单门禁（AUD-V26-23）
const allowedGradientFiles = new Set([
  "src/lib/components/LockScreen.svelte",
  "src/lib/shared-ux/shared-ui/primitives/ArtifactSurface.svelte",
  "src/lib/shared-ux/shared-ui/primitives/EquilibriumSweep.svelte",
  "src/lib/components/cards/ServicePassCard.svelte",
]);
let unauthorizedGradientCount = 0;
const unauthorizedGradientHits = [];
for (const file of codeFiles) {
  const rel = path.relative(repoRoot, file).replace(/\\/g, "/");
  if (allowedGradientFiles.has(rel)) continue;
  const raw = fs.readFileSync(file, "utf8");
  const stripped = stripComments(raw, path.extname(file));
  const matches = stripped.match(/gradient\s*\(/gi) ?? [];
  if (matches.length > 0) {
    unauthorizedGradientCount += matches.length;
    unauthorizedGradientHits.push(`${rel}(${matches.length})`);
  }
}
check(
  unauthorizedGradientCount === 0,
  `src: M00 白名单外发现 ${unauthorizedGradientCount} 处未授权 CSS gradient( (${unauthorizedGradientHits.join(", ")})`,
);

// 3. 桌面四巨石体量硬帽（防止拆薄成果回弹）
const sizeLimits = [
  ["src/lib/components/ViewVault.svelte", 59392, true],
  ["src/lib/components/IdeConsole.svelte", 68000, false],
  ["src/lib/components/mcp/CodingShieldPanel.svelte", 45000, false],
  ["src/lib/components/ViewRegister.svelte", 22528, true],
];
for (const [rel, limit, inclusive] of sizeLimits) {
  const full = path.join(repoRoot, rel);
  if (!fs.existsSync(full)) {
    failures.push(`${rel}: 文件不存在`);
    continue;
  }
  const bytes = fs.statSync(full).size;
  check(
    inclusive ? bytes <= limit : bytes < limit,
    `${rel}: 体量 ${bytes} B 超过上限 ${inclusive ? "<=" : "<"} ${limit} B`,
  );
}

if (failures.length > 0) {
  console.error("verify-desktop-ux: FAIL");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log("verify-desktop-ux: PASS");
console.log(`  scanned files: ${codeFiles.length}`);
console.log(`  backdrop-filter/blur: ${backdropCount}/0`);
console.log(`  localStorage/sessionStorage: ${storageCount}/0`);
console.log(`  fetch(: ${fetchCount}/0`);
console.log(`  {@html: ${htmlDirectiveCount}/0`);
console.log(`  transition: all: ${transitionAllCount}/0`);
console.log(`  animate-pulse: ${animatePulseCount}/0`);
console.log(`  Svelte 4 $:: ${legacyReactiveCount}/0`);
console.log(`  var(--muted): ${mutedVarCount}/0`);
console.log(`  Unicode checkmarks (.svelte): ${checkMarkCount}/0`);
console.log(`  dashed borders outside .av-drop-card: ${dashedViolations}/0`);
console.log(`  ViewVault .rk-tabs: ${rkTabsCount}/0`);
process.exit(0);
