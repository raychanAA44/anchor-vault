# Anchor Vault · 前端编码 Agent UX 与视觉铁律（v7.7 · v2.6.1 · `RD-20261229-01` · src/AGENTS.md）

> 本文档为最高优先级前端约束。唯一产品与 UX 权威真源为 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md (v7.7)`、`M00 · 双端交互物理与感知基线.md (v1.3+)`、`M01_桌面端视觉与UX交互规范.md (v6.2.7)` 与 `M06 (v1.1.4)`。
>
> 后端实装水位（`v2.6.1` · `206e2e2`）：`LATEST_SCHEMA_VERSION = 12`（+ `_meta('iso4217_jpy_minor_v1')`）；实装 `vault_*` IPC **`239/239`** 条（单源 `src/lib/generated/ipcTypes.ts` `99,622 B / 3,987 行` + `ipc_typegen_drift` 门禁，含首个 `tauri::ipc::Response` 零 Base64 二进制返回 `vault_privacy_apply_watermark_bin`）；独立侧车 `anchor-mcp-bridge` `917,504 B`（10 工具 Coding Shield + Git `pre-commit` Fail-Closed）；`# ALLOW_V4_NET:` 精确 **`11/11`**；`packages/browser-bridge` **`28,235 B / 28,494 B (MAX_TARGET, 余 259 B) / 30,720 B`**；双端严格守恒真 **`0 {@html`**（Wi-Fi QR 走 `wifiQr.ts` `pathD` 原生 `<svg>`）与 **`0` 处 Unicode 勾选符 (`U+2713`)**（全站勾选/合规图标一律使用内联矢量 `<svg>`）。

---

## 1. 七项顶层前端架构铁律（v7.7）

1. **顶栏收敛与四主导航（`44px` 锁高，严禁膨胀第 5 主导航）**：左侧单一档案作用域下拉胶囊；居中 4 主导航（**`首页 | 资产[目录·账本·关联] | 注册 | 邮箱`**）；右侧 `⌘K`（单次 `vault_list_entities` 消费 `EntitySummary` 非敏摘要）+ **`+ 速录`** + 分级掩码/全防窥（`⌘.`）+ **`1.5px` 线性一键锁定钮（`⌘L / Ctrl+L`）** + 主题/语言切换。扩展能力无缝嵌入既有骨架：`QuickAccessApp`（含 Win32 Auto-Type）、`CodingShieldPanel`（嵌入 `IdeConsole`）、`SpendReconciliationPanel` / `StatementImportPanel` / `NhiLedgerWorkspace`（嵌入 `资产` 域）、`NoticeBar`（3 键授权 + `16 KiB` 脱敏 `raw_payload_json` 展开）、`SettingsPanel`（14 枚现行 `data-section`，`r6-resilience` 已退役归位 `RecoveryKitDrawer`）。
2. **48 平台 2026 政策与 12 币种动态底座**：严禁硬编码分类、平台或币种数组；100% 动态消费 `categoryTaxonomy.ts`、`platformRegistry.ts`、`platformPolicies.ts` 与 12 币种 `SUPPORTED_CURRENCIES`（ISO-4217 小数位步进，`JPY`/`KRW` 为 0 位）；`ColdStart.svelte` 强制完成离线抄写确认与 3 词全对抽查并原地清零数组，生产态禁止注入 `"0000"` 或演示邮箱/手机号。
3. **多态载体分化、IME 守卫与 Top-Layer 下拉**：物理翻转卡严格守界，普通平台走 `ServicePassCard.svelte`；同平台多号走 `FocusCardDeck.svelte`；多标签走 `CompactTagCluster.svelte`；高频输入统一挂接 Svelte 5 `{@attach}` `imeSafeEnter` 守卫（防中文 IME 选字误提交）；下拉菜单优先采用零依赖 Top-Layer `shared/AnchoredSelect.svelte`（持续清零原生 `<select>`）。
4. **视觉平衡、去重框与零阅读负担**：
   - 严禁常驻虚线框（仅放行 `App.svelte` 拖拽激活态 `.av-drop-card`）、重黑框套重黑框与 `规则信号 · 0` 占位；
   - 全站 Toast 固定右下角安全区，自动避让注册台 `36px` OTP 条与展开态 `IdeConsole`；
   - 文案极简：全站用 **`备注`**（禁 `运维备注`）、无代理标 **`IMAP · 无代理`**、密码区仅留「密码 / 生成 / 内联 SVG 合规徽标」、撞车告警单行 `<= 18` 字。
5. **分级掩码、单租约剪贴板与全站单一事实源**：所有高敏展示经 `masking.ts` 输出（卡面仅露末四位；`full` 全防窥态纯圆点屏蔽且禁用复制/编辑，`RecoveryKitDrawer` / `PlatformLaunchpad` / `Settings` 无明文外泄）；全站敏感复制唯一经 Rust `vault_private_copy` 并在真实成功后再登记 `clipboardLease`；纯浏览器预览态显式标明 `预览 / LOCAL ONLY`。
6. **全生命周期横切面与 M00 共享原语强制挂接**：
   - 新增敏感 Store 数组 → 必入 `doResetStore()`；新增顶层模态/抽屉 → 必接入 `OverlayCoordinator` 与 `closeTopmost()` `Esc` 退栈；新增可编辑表单 → 必调 `registerDirtyGuard()`；触发锁定 → 必调唯一 `requestVaultLock()`；
   - 物理交互优先复用 `src/lib/shared-ux/` 原语（`ArtifactSurface` / `SecretActionPill` / `OdometerNumber` / `CountdownNumber` / `EquilibriumSweep`）与 17 点 CSS `linear()` 真弹簧。
7. **双主题 WCAG AA 与 `M00` 光学微光白名单**：深渊墨金（Dark）与报纸×安德森日间版（Light）正文对比度 `>= 4.5:1`，OKLCH 色阶 + 暖陶 `--warn`，`0 var(--muted)`；仅放行 `M00` 宪法授权的 12 处光学微光/扫光原语（`ArtifactSurface` / `EquilibriumSweep` / `ServicePassCard`）与 2 处遮罩（`LockScreen`），严禁新增业务装饰渐变与 `backdrop-blur`。

---

## 2. Anti-AI-Slop、反巨石与性能红线（一票否决）

| 绝对禁止（NEVER） | 强制替代方案（MUST USE） |
| :--- | :--- |
| Unicode Emoji、Unicode 勾选符、外链图片/CDN 图标、`snake_case` UI 文案 | `1.5px` 线性内联 SVG + 纯本地 `BrandLogo.svelte`（48 平台 + FNV-1a 降级） |
| `transition: all`、`animate-pulse`、`backdrop-blur`、`var(--muted)`、未授权业务渐变 | 仅动画化 `transform` / `opacity` 与 `linear()` 弹簧；切后台防窥用零模糊纯色幕布 |
| 以瘦身为名删减既有能力或堆胖受护组件 | 模块化拆分子组件/子 Store（硬帽：`ViewVault <= 59,392 B`、`IdeConsole <= 68,000 B`、`CodingShieldPanel <= 45,000 B`、`ViewRegister <= 22,528 B`；`StatementImportPanel` 软目标 `<= 18,000 B`） |
| 列表主列文字被价格挤压折行 | 主列 `minmax(0, 1fr)` 单行省略，右侧价格/周期槽 `white-space: nowrap` + `tabular-nums` |
| 前端 `fetch` / `WebSocket` / `localStorage` / `{@html` / 裸调 `navigator.clipboard` | 一律走 Tauri `vault_*` IPC（`239/239` 单源 `ipcTypes.ts`）与 `vault_private_copy` |

---

## 3. Svelte 5 提交前强制自检

- [ ] 100% Svelte 5 Runes（`$state` / `$derived` / `$effect`），零 Svelte 4 `$:` 语法。
- [ ] `pnpm run ux:check:desktop`（`scripts/verify-desktop-ux.mjs`）与 `pnpm run ux:check:mobile` 全绿 PASS。
- [ ] `pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-ssot-parity.ps1` `10/10` PASS。
- [ ] `pnpm run check` 与 `pnpm run mobile:check` 严格 `0 errors and 0 warnings`；`pnpm run build` 与 `pnpm run mobile:build` 无错产出；未在真机实测项诚实标 `UNVERIFIED`。
