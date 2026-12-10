# Anchor Vault · 前端编码 Agent UX 与视觉铁律（v6.0 · src/AGENTS.md）

> 本文档为最高优先级前端约束。唯一产品与 UX 权威真源为 `SPEC.md (v6.0)` 与 `M01_桌面端视觉与UX交互规范.md (v6.0)`。任何组件开发、重构或样式调整均须先通过本铁律核验。

---

## 1. 六项顶层前端架构铁律（v6.0）

1. **顶栏收敛与四主导航（`44px` 锁高）**：
   - 左侧单一档案作用域下拉胶囊（`全部档案 ▾ / 单档案 ▾`，首页资产条禁止重复印出档案名）；
   - 居中 4 大主导航：**`首页`** | **`资产`**（内嵌 `目录 | 账本 | 关联` 三态视角）| **`注册`**（辅助开新号工作台）| **`邮箱`**（隔离收件中枢）；
   - 右侧：`⌘K` 秒搜 + **`+ 速录`**（`QuickAddModal` 3 步无键盘录入）+ 分级掩码/全防窥开关（`⌘.`）+ 主题/语言切换。
2. **两级聚合类目与动态注册表驱动**：
   - 严禁硬编码旧版复合分类或平台数组；所有类目与平台瓷砖 100% 动态读取 `src/lib/registry/categoryTaxonomy.ts`（4 基础资料 + 6 大一级服务域 + 二级子类）与 `src/lib/registry/platformRegistry.ts`（36+ 内联矢量 `BrandLogo` + 活跃度排序 + `default_fields` 渐进声明 + 拓展插槽）。
3. **多态载体分化与弹性空间焦距**：
   - 物理翻转卡（`PaymentFlipCard` / `IdentityFlipCard` / `SimFlipCard` / `RecoveryFlipCard` / `RuntimeNodeFlipCard`）严格只用于对应物理器物或纯 VPS/代理节点；普通平台账号统一走 `ServicePassCard.svelte`（`engineering / pass / identity`）；
   - 同平台多账号/多关联卡走 `FocusCardDeck.svelte`（1 主焦 + 微缩堆积点击 `320ms` 平滑放大）；多标签/底座走 `CompactTagCluster.svelte`（常态 `<= 3` 枚 + `+N` 流式展开）。
4. **交互四态生命周期与防跳脱**：
   - 严禁常驻虚线拖拽框与详情底部全宽虚线账单框；拖拽靶区仅在 `draggingEntityId !== null` 时动态浮现，松手自动写 `field_history` 并提供 `[撤销]` Toast；
   - 账本与详情卸除“重框套重框”，统一采用阶梯底色（Surface Elevation）+ 极细发丝分隔线，周期金额必须显式标出 `/月`、`/年`、`/季`。
5. **分级露头尾掩码与全局单一仲裁**：
   - 所有敏感显示一律经 `src/lib/vault/masking.ts` 输出（CVV / PIN / `<= 6` 位强制全掩码；银行卡正面仅露末四位 `•••• •••• •••• 4821`；`>= 10` 位密码私人常态自然露首尾；`maskingMode === 'full'` 瞬间全圆点并广播回正所有翻转卡）；
   - 全站共享唯一 `clipboardLease.svelte.ts`、`AnchoredPopover.svelte` 与 `Esc` 逐层退栈。
6. **双主题 WCAG AA 与视觉语义色宪法**：
   - 深渊墨金（Dark：`#0A0908` / `#CAA862`）与报纸×安德森日间版（Light：`#ECE7DC` / `#F5F1E8` + 硬墨影），正文对比度 `>= 4.5:1`；
   - 图谱正常归属/扣款边线锁定低饱和暖灰/古铜色，SSO 依赖锁定冷钢蓝虚线，朱砂红 `--err` 绝对独占真实风险、过期、封禁与跨组冲突。

---

## 2. Anti-AI-Slop 与性能红线（一票否决）

| 绝对禁止（NEVER） | 强制替代方案（MUST USE） |
| :--- | :--- |
| Unicode Emoji、外链图片/CDN 图标、`snake_case` UI 文案 | `1.5px` 线性 SVG + 纯本地内联 `BrandLogo.svelte`（冷门域名走 FNV-1a 单字母降级） |
| `transition: all`、`animate-pulse`、大面积 `backdrop-blur`、高饱和霓虹渐变 | 仅动画化 `transform` 与 `opacity`（`cubic-bezier(0.22, 1, 0.36, 1)`）；仅允许 `ServicePassCard` 票根态极克制静态漫反射底色微光 |
| 删减核心能力换取体积下降（反截肢） | 模块化拆分子组件（`vault/*`、`register/*`、`mail/*`），严守 `ViewVault < 58 KB`、`ViewRegister < 52 KB` |
| 列表主列文字被价格挤压成竖排字 | 主列 `minmax(0, 1fr)` 单行省略，右侧价格/状态定宽 `white-space: nowrap` + `tabular-nums` |
| 前端 `fetch` / `WebSocket` / `localStorage` 存业务数据 | 统一经 Tauri `invoke` 走 `vault_*` 命令；纯浏览器预览态显式标明 `预览 / LOCAL ONLY` |

---

## 3. Svelte 5 与提交前自检清单

- [ ] 100% Svelte 5 Runes（`$state` / `$derived` / `$effect`），零 Svelte 4 `$:` 语法。
- [ ] `npm run check` 严格输出 `svelte-check found 0 errors and 0 warnings`；`npm run build` 无错产出。
- [ ] 真机 `1280×800` 双主题实截核验：0 横向溢出、0 控制台报错、0 常驻虚线框、0 明文 16 位正面卡号、摘要数字与下钻列表严格相等。