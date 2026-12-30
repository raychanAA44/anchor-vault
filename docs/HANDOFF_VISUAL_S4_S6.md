<!-- ARCHIVE_NOTICE_20261229 -->
> **已归档历史视觉交接记录（非现行 · 2026-12-29）**：本文件为早期 `v0.5` 视觉壳阶段留档，**严禁作为现行开发依据**。现行前端规范请查阅 [src/AGENTS.md](../src/AGENTS.md) 与 `00-AnchorVault现行真源/M01_桌面端视觉与UX交互规范.md`（`v6.2.7`）。

# H-AV-VISUAL-S4-S6 · 视觉轨交接文档（S4 / S5 / S6）

> 角色：视觉轨接任（原 Kiro agent 额度耗尽后移交）
> 日期：2026-11-30
> 工作区：`D:\租界\一号大楼\idea\moneymoney`
> 参考 SSOT（只读）：`D:\Obsidian\程序开发\moneymoney`
> 状态：**S4 / S5 / S6 本阶段视觉壳与交互骨架已完成并验收；未接真实 Rust/LLM/加密后端。**

---

## 1. 交付结论

| 切片 | 状态 | 说明 |
|---|---|---|
| S4 关联图谱 | DONE | Canvas 2D、四类透视滤镜、三布局、Verlet 物理、450ms 形变、缩放/平移/钉死/换绑、Inspector |
| S5 底部 IDE 控制台 | DONE | 三标签真实交互；指令台 7 态 FSM、成品视口、注入/撤销；本地工具 5 项；MCP 提案与审计 |
| S6 冷启动 / 空态 / 错误态 / 快捷键 | DONE | 五步冷启动、四视图空态、顶沿错误条 + 字段错误、键位图谱、命令面板、设置抽屉、锁屏视觉壳 |
| S3 注册台 06 账单地址 | VERIFIED | 无缺陷；1600×1000、控制台默认 196px 下 6 个 block 全部可见，06 块 `top=503 / bottom=565` |
| 基线轨 | 未改动 | `schemas/**`、`src-tauri/**`、`Cargo.toml` 本轮未触碰 |

验收命令结果：

```
pnpm exec svelte-check --tsconfig ./tsconfig.json --output machine
COMPLETED 138 FILES 0 ERRORS 0 WARNINGS

pnpm run build
149 modules transformed
built successfully
```

浏览器 CDP 实跑（内部 Chrome headless，1600×1000）：

```
0 Runtime.exceptionThrown
0 console.error
overflowX = false
overflowY = false
```

---

## 2. S3 账单地址块核验记录

结论：**之前只是截图取景未滚到该块，不是功能或渲染缺陷。**

运行态测量（默认控制台打开、控制台高度 196px）：

```json
{
  "paneClient": 692,
  "paneScroll": 692,
  "count": 6,
  "last": { "top": 503, "bottom": 565 }
}
```

- `.compose-pane` 无滚动溢出（client = scroll）。
- 6 个 block 完整存在。
- `06 账单地址` 块在可视区内。
- `随卡账单 / 独立地址` 切换、`addrLockedToCard`、右侧 ZIP 行均按现有逻辑渲染。
- 证据截图：`tmp/visual-check/26-register-real.png`。

---

## 3. S4 关联图谱

### 3.1 新文件

| 文件 | 职责 |
|---|---|
| `src/lib/graph/graphModel.ts` | 图谱 Mock SSOT、四类滤镜 BFS、风险逐跳深度、Verlet 预计算、分层/引力井布局、四叉树命中 |
| `src/lib/components/ViewGraph.svelte` | Canvas 渲染、相机、物理循环、交互、Inspector、图例/遥测 |

### 3.2 数据规模与语义

- 64 节点 / 89 条去重关联边。
- 节点类型：identity / email / phone / address / card / account / proxy / ip / container / key。
- 四类滤镜：
  - `全部脉络`：全量。
  - `风险传导`：从 `Oracle · Old-US` 等无入边污染源出发，沿 taint 边 BFS，记录逐跳深度并绘制 0/180/360ms 涟漪。
  - `隐性关联`：shadow 边 + shadow 节点。
  - `跨组冲突`：conflict 边 + conflict 节点。
- 三布局：
  - `物理星图`：Velocity Verlet，预计算 280–300 轮后实跑。
  - `分层拓扑`：四层 band，每层超过 9 个节点自动分 2–3 个子列，避免单列过长。
  - `分组引力井`：四个隔离分组聚成引力井。

### 3.3 已实现交互

- `devicePixelRatio` 适配；RAF 循环；应用内 60fps 遥测。
- 指针中心滚轮缩放 `0.35×–2.4×`；拖拽平移 + 惯性；双击空白适应画布。
- `Alt+单击` 钉死/解锁；`Shift+拖拽` 换绑预览（本地 Edge 数组，不持久化）。
- 双击有 `vaultId` 的节点跳转资产库并定位记录；无档案节点打开 Inspector。
- 三阶语义变焦：宏观核心、标准短名、微距 mini-card + COPY 热区。
- 悬停 200ms 定向光流、活跃边粒子、风险逐跳涟漪。
- 右侧 318px Inspector：分组、层级、关联度、风险态、关联边、隐私复制、隔离整改建议送入指令台。
- 四叉树 `GraphHitIndex` 用于命中测试。
- 屏幕阅读器文本等价 `<ul class="sr-only">`。

### 3.4 本阶段未做

- `>1500` 节点 WebGL 后端与 200ms 交叉淡入淡出。
- 真实图数据 IPC / SQLCipher 读写。
- 换绑写回 `field_history`（当前仅前端预览 + Toast）。

---

## 4. S5 底部 IDE 控制台

### 4.1 文件

- `src/lib/components/IdeConsole.svelte`（重写，原文件存在 14 个 svelte-check 错误）。
- `src/lib/stores/appState.svelte.ts` 中新增 `consoleDraft / consoleDraftSeq / consoleUndoSeq`。

### 4.2 三标签

**指令台**
- 7 态 FSM：`IDLE → INTENT_PARSE → AIRGAP_GATE → TOOL_EXEC → SYNTHESIS → ARTIFACT_READY → COMMITTED / UNDO`。
- 发丝步骤流：编号 + 域标牌 + 毫秒。
- 成品视口：风险链 / IP 体检 / OTP 清扫 / 注册草案四类确定性产物。
- 注入主画布预览、撤销本次注入。
- 完成后自动收叠为摘要，可展开审计。
- 24px 透明脱敏气闸：LOCAL/BYOK 切换、`检视外发报文` JSON 折叠面板。
- 快捷指令：查风险传导 / 体检当前 IP / 搜孤儿关联边 / 清过期 OTP。

**本地工具**
- `LOCAL ENGINE · 0 LLM`。
- `/audit` 六维体检、`/ip` 沙盒探测、`/history` 七表寻迹、`/risk` 传播链、`/mail-scan` 漏录反查。
- 默认 196px 高度下 5 个工具与 6 行结果全部可见（tight 排布）。

**外部协议**
- Named Pipe / Unix Socket 端点显示。
- Claude Code / Cursor 客户端与权限域。
- 2 条批量提案，放行/拒绝/全部放行。
- 授权审计日志。
- 提案数量同步底栏 `待审变更 · N`。

### 4.3 高度与可达性

- 拖拽范围 120px–60vh；实测拖到 390px 正常。
- 双击复位 196px。
- resizer 键盘 `ArrowUp / ArrowDown / Home / End`。
- `< 168px` 进入 compact（隐藏快捷条与右侧成品视口），`< 250px` 进入 tight（压缩步骤流 / 工具行 / 成品行）。

---

## 5. S6 冷启动 / 空态 / 错误态 / 快捷键

### 5.1 冷启动

文件：`src/lib/components/ColdStart.svelte`

五步：
1. 主题与语言（深渊墨金 / 宣纸亮色；zh-CN / en-US，实时热切换）。
2. 主密码铸造：四阶熵值条、至少 12 位、三类字符、常见词检查、二次确认；低于中强度需勾选风险确认。
3. 恢复短语：24 词、可遮罩；随机抽 3 个词位，按序点选还原；通过后强制 10 秒离线备份倒计时。
4. 信任证明：0 外部连接、SQLCipher、Argon2id、Ollama/BYOK disabled、24px 气闸样例。
5. 第一张卡：带“示例·非真实数据”水印的拟态卡，可录入、导入或跳过空总览。

右侧“本机信任账本”逐步说明零网络基线、熵值标准、抄写协议、静默快照、首条资产。

### 5.2 空状态

文件：`src/lib/components/EmptyState.svelte`，由 `App.svelte` 在 `appState.demoEmpty` 时按当前页渲染。

- 总览：发丝清单骨架 + 居中 CTA；隐藏三联遥测带。
- 资产库：210/300/1fr 三栏骨架，分类计数 0 不隐藏。
- 注册台：6 类槽位全部保留并标注“尚未录入”；右侧灰态预填单。
- 图谱：静态居中星图骨架，节点 <5 不启用物理。

### 5.3 错误态

- `NoticeBar.svelte`：顶沿 38px 通道异常条，重试/切换代理/关闭。
- 注册台字段错误：平台输入红边 + 11.5px 下方修复指引；由设置“状态预览”触发。
- 导入冲突：MCP 提案进入待审，不直写主库。

### 5.4 快捷键与浮层

- `KeymapOverlay.svelte`：macOS / Windows-Linux 键帽自动切换，四组快捷键。
- `CommandPalette.svelte`：Ctrl/⌘ K 本地秒搜，覆盖导航、资产、动作。
- `SettingsPanel.svelte`：外观、安全、状态预览、关于四段。
- `LockScreen.svelte`：Ctrl/⌘ L 锁定视觉壳；当前任意非空密码可解锁。
- 全局快捷键在 `src/App.svelte`：
  - `Ctrl/⌘ K` 搜索；`Ctrl/⌘ J` 控制台；`Ctrl/⌘ /` 键位图谱。
  - `Ctrl/⌘ 1–4` 主视图；`Ctrl/⌘ Shift 1–3` 控制台标签。
  - `Ctrl/⌘ L` 锁定；Windows `Ctrl+Alt+L` 隐私遮蔽；macOS `⌘.`。
  - `Ctrl/⌘ Shift C` 复制最新验证码；`Ctrl/⌘ Z` 撤销指令台注入。
  - `Esc` 浮层退栈；锁定态不可用 Esc 绕过。
- 键帽显示统一走 `src/lib/platform.ts`，Windows 显示 Ctrl，macOS 显示 ⌘。

---

## 6. 变更文件清单

### 新增

```
src/lib/graph/graphModel.ts
src/lib/i18nVisual.ts
src/lib/platform.ts
src/lib/components/ColdStart.svelte
src/lib/components/EmptyState.svelte
src/lib/components/KeymapOverlay.svelte
src/lib/components/CommandPalette.svelte
src/lib/components/SettingsPanel.svelte
src/lib/components/NoticeBar.svelte
src/lib/components/LockScreen.svelte
tmp/visual-check/            # 32 张验收截图
docs/HANDOFF_VISUAL_S4_S6.md # 本文
```

### 修改

```
src/App.svelte
src/app.css
src/lib/i18n.ts
src/lib/stores/appState.svelte.ts
src/lib/components/ViewGraph.svelte      # 重写
src/lib/components/IdeConsole.svelte     # 重写，修复原 14 个错误
src/lib/components/TopBar.svelte
src/lib/components/BottomBar.svelte
src/lib/components/Toast.svelte
src/lib/components/ViewVault.svelte      # 接收 focusVaultId
src/lib/components/ViewRegister.svelte   # 字段错误 + select 宽度修复
```

### 未改动

```
schemas/**
src-tauri/**
Cargo.toml
package.json（未新增依赖）
```

---

## 7. 截图索引

目录：`tmp/visual-check/`

| 文件 | 内容 |
|---|---|
| `01-overview-dark.png` | 深色总览默认态 |
| `02-graph-all-force.png` | 图谱全部脉络 / 物理星图 |
| `03-graph-inspector.png` | 节点 Inspector（4 关联边） |
| `04-graph-risk-layered.png` | 风险传导 / 分层拓扑 |
| `05-graph-shadow-wells.png` | 隐性关联 / 分组引力井 |
| `06-console-artifact.png` | 指令台成品视口（风险链） |
| `07-console-injected.png` | 注入预览 + 撤销按钮 |
| `08-console-tools-default.png` | 本地工具 196px 高度 6 行结果全显 |
| `09-console-tools-tall.png` | 控制台拖高 390px |
| `11-console-mcp-tall.png` | 外部协议 / 提案 / 审计 |
| `12-keymap.png` | 按键图谱 |
| `13-command-palette.png` | Ctrl/⌘ K 命令面板 |
| `01-palette-filter.png` | 面板筛选 “Mercury” |
| `14-settings.png` | 设置抽屉 |
| `15-cold-step1.png` | 冷启动 1 主题语言 |
| `16-cold-step2-empty.png` | 冷启动 2 空态 |
| `17-cold-step2-strong.png` | 冷启动 2 强密码通过 |
| `18-cold-step3-phrase.png` | 冷启动 3 短语遮罩 |
| `19-cold-step3-verified.png` | 3 词验证通过 + 倒计时 |
| `20-cold-step4.png` | 信任证明 |
| `21-cold-step5.png` | 第一张卡 |
| `22-empty-overview.png` | 空总览 |
| `23-empty-vault.png` | 空资产库 |
| `24-empty-register.png` | 空注册台 |
| `25-empty-graph.png` | 空图谱 |
| `26-register-real.png` | 真实注册台 + 06 账单地址可见 |
| `27-register-field-error.png` | 字段格式错误 |
| `28-error-notice.png` | 通道异常顶条 |
| `29-graph-light.png` | 宣纸亮色图谱 |
| `02-airgap-payload.png` | 脱敏气闸外发报文 |
| `05-lock.png` | 锁屏视觉壳 |
| `30-tools-verified.png` | 工具结果 6 行可见性复验 |

---

## 8. 关键实现约束（接手必读）

1. **文件边界**
   - 视觉轨：`src/**` 下的 Svelte / TS。
   - 基线轨：`schemas/**`、`src-tauri/**`、`Cargo.toml`。本轮未动，后续不要交叉覆盖。
2. **前端零外连**
   - `src/**` 禁止 `fetch` / `XMLHttpRequest` / `WebSocket` / `localStorage` 业务数据。
   - 当前 `rg` 检查为 0 命中。
3. **无新增依赖**
   - 图谱物理、四叉树、布局、图标均为本机自实现；`package.json` 未新增包。
4. **i18n**
   - 新切片文案集中在 `src/lib/i18nVisual.ts`，`i18n.ts` 的 `t()` 会回退到该词典。
   - 新 UI 不再散落单语硬编码；Mock 数据与产品专有名词除外。
5. **主题**
   - 唯一同步点：`App.svelte` 的 `$effect` 同步 `documentElement[data-theme]` 与 `body.masked`。
   - 画布颜色由 `ViewGraph` 读取 CSS 变量，并由 `MutationObserver` 监听主题切换。
6. **状态**
   - 新增全局字段：`settingsOpen / keymapOpen / paletteOpen / coldStartOpen / locked / demoEmpty / demoFieldError / focusVaultId / notice / consoleDraft / consoleDraftSeq / consoleUndoSeq`。
   - 跨组件动作走 `appState`，不要新增事件总线。

---

## 9. 下一步接手点

1. **S4 接真实图数据**
   - 将 `graphModel.ts` 的 `graphNodes / graphEdges` 替换为 Rust `vault_graph_projection` 的 IPC 结果；保持 `GraphNode / GraphEdge` 类型不变即可复用全部布局与交互。
   - 换绑写回 `field_history` 时，在 `ViewGraph` 的 `onPointerUp` 换绑分支调用 `vaultClient` / Tauri IPC。
2. **S5 接真实执行**
   - `IdeConsole.execCmd` 的确定性产物可保留；将意图解析/工具调用替换为 Rust 脱敏气闸与本地工具接口。
   - 不要在前端直接请求 Ollama/BYOK；必须经 Rust 受控网络模块。
3. **S6 接真实安全**
   - `ColdStart` 的密码/短语当前只在组件内存；接 Rust 时替换为 Argon2id 铸造与恢复短语校验。
   - `LockScreen` 当前任意非空密码可解锁，仅视觉壳；必须接 Rust 密钥模块后再对外宣称安全。
4. **渐进增强**
   - 节点数 >1500 时在 `ViewGraph` 增加 WebGL 渲染分支；保留当前 Canvas 2D 作为回退。
   - 自定义键位重绑定可在 `SettingsPanel` 增加“键位”分区，读取/写入 Rust 配置。
5. **仍缺的 S6 子项**
   - 30 天回收站与批量事务撤销（CH-12）。
   - 图谱 Canvas→WebGL 的 200ms 淡入淡出。
   - 粘贴即编译、外部 MCP 顶沿授权条。

---

## 10. 复现与验收命令

```powershell
cd "D:\租界\一号大楼\idea\moneymoney"

# 静态检查
pnpm exec svelte-check --tsconfig ./tsconfig.json --output machine

# 生产构建
pnpm run build

# 本地预览
pnpm dev --host 127.0.0.1
# http://127.0.0.1:1420/
```

本轮截图使用 Chrome headless + CDP 在 1600×1000 下完成；dev server 已在交付时关闭。截图目录为 `tmp/visual-check/`，未纳入构建产物。

---

## 11. 诚实边界

- 本阶段交付的是**前端视觉壳、交互骨架与本地 Mock 数据**，不是可上线的加密/LLM 成品。
- “60fps” 为应用内 RAF 遥测读数，不等于第三方便携设备基准测试。
- 图谱换绑、MCP 提案、冷启动密码、恢复短语、锁屏解锁均为本地 UI 状态；未写 SQLCipher，未产生真实密钥。
- 现有 S1 卡包材质仍保留 Kiro 阶段的 `linear-gradient` 实现，未在本轮重做；若严格执行“绝对零渐变”，应另开视觉修正切片。
