# Anchor Vault · 前端编码 Agent UX 与视觉铁律（v7.4 · `RD-20261224-02` · src/AGENTS.md）

> 本文档为最高优先级前端约束。唯一产品与 UX 权威真源为 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md (v7.4)`、`M00 · 双端交互物理与感知基线.md (v1.3)`、`M01_桌面端视觉与UX交互规范.md (v6.2.4)` 与 `M06 (v1.1.3)`。
>
> 后端现行水位（WO-R6-03A 收口）：`LATEST_SCHEMA_VERSION = 12`（`0011_passkeys_and_http_acl.sql` + `0012_share_travel_spend_guard.sql` 已实装封板）；实装 `vault_*` IPC **234 条**（234/234 零孤儿，单源 `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` 门禁）；Coding Shield **163 条规则** + `.avignore` + `prompt-submit`；`exec.http` 三维 ACL + `http_acl_rules` 持久化（`ADV-20`）；`# ALLOW_V4_NET:` 精确守恒 **`11/11`**；`packages/browser-bridge` 双门禁体量红线 **`28,355 B / 28,494 B (MAX_TARGET, 余 139 B) / 30,720 B`**；双端前端严格守恒真 **`0 {@html`**（Wi-Fi QR 走 `wifiQr.ts` `pathD` 原生 `<svg>`）。

---

## 1. 七项顶层前端架构铁律（v7.0）

1. **顶栏收敛与四主导航（`44px` 锁高，严禁膨胀第 5 主导航）**：左侧单一档案作用域下拉胶囊；居中 4 主导航（**`首页 | 资产[目录·账本·关联] | 注册 | 邮箱`**）；右侧 `⌘K` + **`+ 速录`** + 分级掩码/全防窥（`⌘.`）+ **`1.5px` 线性一键锁定钮（`⌘L / Ctrl+L`）** + 主题/语言切换。Wave R5 新增能力必须无缝嵌入既有骨架：`QuickAccessApp`（独立浮窗，跨窗同步主题/语言）、`CodingShieldPanel`（嵌入 `IdeConsole`）、`NhiLedgerWorkspace` / `NhiRotationDrawer`（嵌入 `资产` 域与审计抽屉）、`NoticeBar`（3 键授权 + Agentic Autofill 审批条）、离线 PDF 急救卡 / 哈希链审计 / 云目录同步（嵌入 `SettingsPanel`）。
2. **48 平台 2026 政策与动态注册表驱动**：严禁硬编码分类或平台数组；100% 动态消费 `categoryTaxonomy.ts`、`platformRegistry.ts` 与 `platformPolicies.ts`。注册台与 `QuickAddModal` 按 `primary_auth_paradigm` 动态显隐密码框，`RecoveryKitDrawer` 按 `recovery_artifact` 5 态分流，选定平台后注册台顶部自动收折为 `40px` 单行摘要条。
3. **多态载体分化与具象叠卡聚焦**：物理翻转卡严格守界，普通平台走 `ServicePassCard.svelte`；同平台多号走 `FocusCardDeck.svelte`（`2.5px` 品牌左沿 + 微阴影叠层）；多标签走 `CompactTagCluster.svelte`（常态 `<= 3` 枚 + `+N` 流式展开）。
4. **视觉平衡、去重框与零阅读负担**：
   - 首页主体收束于 `max-width: 980px`；账本单卡负荷左移至环图下方实现左右底沿齐平（高差 `<= 80px`）；邮箱三栏锁为 `208px / minmax(340px, 1fr) / minmax(420px, 1.15fr)`；
   - 严禁常驻虚线拖拽框、全宽虚线账单框、表单中部常驻多芯片灰框墙（收进 `AnchoredPopover`）与 `规则信号 · 0` 占位；
   - 全站 Toast 固定右下角安全区，自动避让注册台 `36px` OTP 条与展开态 `IdeConsole`（`>= 14px` 净空）；
   - 文案极简：全站用 **`备注`**（禁 `运维备注`）、无代理标 **`IMAP · 无代理`**、密码区仅留「密码 / 生成 / ✓ 合规」、撞车告警单行 `<= 18` 字。
5. **分级掩码与全站单一事实源**：所有高敏展示经 `masking.ts` 输出（卡面仅露末四位；`full` 态回正全部翻转卡、遮罩 MCP 活跃租约/外部 L2 模型/政策覆写并强锁表单密码框为 `type="password"`，仅保留锁屏与紧急「全部吊销」）；摘要读数与下钻列表严格消费同一派生数组。
6. **全生命周期横切面与 M00 共享原语强制挂接**：
   - 新增敏感 Store 数组 → 必入 `vaultStore.svelte.ts` `doResetStore()`；
   - 新增顶层模态/抽屉 → 必接入 `OverlayCoordinator` 与 `App.svelte` `closeTopmost()` `Esc` 优先退栈；
   - 新增带未保存输入的表单/编辑器 → 必调 `lifecycleGuard.ts` `registerDirtyGuard()`；
   - 触发锁定 → 必调唯一 `requestVaultLock()`，严禁私写局部锁定逻辑；
   - 高危/数值/卡片交互优先复用 `src/lib/shared-ux/` 原语（`ArtifactSurface` / `SecretActionPill` / `OdometerNumber` / `CountdownNumber` / `StaticNumericTransition` / `EquilibriumSweep`）。
7. **双主题 WCAG AA 与视觉语义色宪法**：深渊墨金（Dark）与报纸×安德森日间版（Light）正文对比度 `>= 4.5:1`，严禁在任何抽屉或面板硬编码暗色 RGB（统一走 `var(--bg-*)` / `var(--t-*)` / `var(--l-*)`）；图谱正常边暖灰/古铜、SSO 冷钢蓝虚线、朱砂红 `--err` 独占风险/过期/冲突/VoIP 阻断。

---

## 2. Anti-AI-Slop、反巨石与性能红线（一票否决）

| 绝对禁止（NEVER） | 强制替代方案（MUST USE） |
| :--- | :--- |
| Unicode Emoji、外链图片/CDN 图标、`snake_case` UI 文案 | `1.5px` 线性 SVG + 纯本地内联 `BrandLogo.svelte`（48 平台 + FNV-1a 降级） |
| `transition: all`、`animate-pulse`、`backdrop-blur`、高饱和霓虹渐变 | 仅动画化 `transform` / `opacity`；切后台防窥用零模糊纯色幕布 |
| 以瘦身为名删减既有核心能力或继续堆积巨石单文件 | 模块化拆分子组件/子 Store（严守 `ViewVault < 58 KB`、`ViewRegister <= 22 KB`；`RD-R6-01` 拆薄 `vaultStore.svelte.ts` / `SettingsPanel.svelte` / `ViewMail.svelte` / `IdeConsole.svelte`） |
| 列表主列文字被价格挤压折行 | 主列 `minmax(0, 1fr)` 单行省略，右侧价格/周期槽 `white-space: nowrap` + `tabular-nums` |
| 前端 `fetch` / `WebSocket` / `localStorage` 存业务数据 | 一律走 Tauri `vault_*` IPC（234 条实装，单源 `src/lib/generated/ipcTypes.ts`）；纯浏览器预览显式标明 `预览 / LOCAL ONLY` |

---

## 3. Svelte 5 提交前强制自检

- [ ] 100% Svelte 5 Runes（`$state` / `$derived` / `$effect`），零 Svelte 4 `$:` 语法。
- [ ] `pnpm run check` 严格输出 `svelte-check found 0 errors and 0 warnings`；`pnpm run build` 无错产出。
- [ ] 真机 `1440×900` & `1280×800` 双主题实截核验：0 横向溢出、0 控制台报错、0 常驻虚线框、0 明文 16 位正面卡号、`L1–L8` 全生命周期剧本全绿；未真机实测面板诚实标 `UNVERIFIED`。
