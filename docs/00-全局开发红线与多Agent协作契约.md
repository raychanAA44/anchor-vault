# AGENTS.md — Anchor Vault 全局开发红线与多 Agent 协作协议

> **致所有 Coding Agents / Reviewer Agents**：  
> 在本仓库编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。任何违反本文件“一票否决红线”的提交（PR / Patch），无论功能是否跑通，一律直接打回重写。

---

## 1. 产品北极星（不可偏移）

**Anchor Vault** 是一款**极轻量、纯离线（Zero Outbound Network）**的数字身份拓扑与运行时凭据中枢。  
它不是传统密码管理器，也不是传统 B 端后台系统。它以**核心资产（邮箱、手机、银行卡、身份地址、代理/VPS/SSH）为轴心**，围绕**“查询（Query）+ 关联（Association）”**两个基点展开一切能力，面向多账号操盘手与本地 AI Agents 提供极速检索、防关联审计、单次触发加密与零信任凭据调度。

---

## 2. 一票否决红线（Hard Vetoes）

### 2.1 纯离线与安全架构红线
1. **严格零外连（Zero Outbound Network）**
   * `tauri.conf.json` 的 CSP 必须写死 `connect-src 'none'`（仅允许 Tauri 内部 IPC 通信）。
   * Rust 后端**严禁**引入任何主动发起外部网络请求的依赖（禁止 `reqwest`、`ureq`、`surf`、`hyper` client、`tokio-tungstenite` 外部连接等）。
   * 前端**严禁**使用 `fetch`、`XMLHttpRequest`、`WebSocket` 访问任何公网 URL，严禁引用任何外部 CDN 字体、图标或脚本。
   * **不做**任何在线测活（Ping、SSH 拨测、代理测速、云同步、遥测上报）。
2. **全内存热图谱 + 冷热物理隔离**
   * **严禁**使用 SQLite（禁止 `rusqlite`、`sqlx`、`tauri-plugin-sql`）落盘，彻底杜绝 `.wal` / `.shm` 临时明文碎片。
   * 热图谱常驻内存（目标 `< 1MB`），落盘采用 `MessagePack + Zstd` 单体加密块；冷资产（登录态 `storageState.json`、SSH `.pem` 私钥原文）独立 Zstd 加密分块懒加载。
   * 所有持有明文密钥、密码、敏感字段的 Rust 结构体必须派生或实现 `zeroize::ZeroizeOnDrop`，锁屏、休眠或退出瞬间强制清零内存。
3. **禁止触碰杀毒软件红线（Anti-InfoStealer）**
   * Rust 本地扫描器（M9 轨道 A）**绝对禁止**读取 Chrome/Edge/Arc 的加密 `Cookies` SQLite 数据库，禁止调用 Windows DPAPI / App-Bound Encryption 或 macOS Keychain 强行解密第三方浏览器凭据。
   * 活体浏览器登录态捕获**仅允许**通过 `packages/browser-bridge/`（无网络权限 Manifest V3 插件）经操作系统原生 `Native Messaging`（stdio 本地管道）显式推送。
4. **AI 零信任写入闸（Zero-Trust Mutation Gate）**
   * 任何外部 Agent（MCP）、本地解析器（Ingest）或本地扫描器（Sentinel）**严禁直接写入或删除主库数据**。
   * 所有自动产生的变更必须封装为 `MutationProposal` 投递至 `Staging Inbox`（暂存确认箱），经人类审核 Diff 并手动确认后方可合并落盘。
   * 登录态 `storageState.json` 原文**绝对禁止**返回给云端 LLM 上下文，仅允许通过本地 `0600` 临时 RAM 句柄或本地 IPC 交付给受控执行器。

### 2.2 单画布 UX 反膨胀铁律
1. **Zero-Sidebar（零导航栏、零多页面）**
   * **严禁**生成左侧导航栏、右侧固定功能菜单、底部 Tab 栏、多页面路由（禁止引入任何前端 Router 库）或独立的 Dashboard 统计概览页。
   * 全应用只有一个主画布容器（`App.svelte`）。
2. **主界面 5 控件预算（UI Budget ≤ 5）**
   * 在未选中任何节点、未呼出指令面板的静默状态下，顶部 44px 极简融合栏之外不可出现任何常驻按钮/工具条；顶栏常驻控件总数**严格不超过 5 个**：
     1. 万能搜索/指令框（`Cmd/Ctrl + K`）
     2. 轴心切换胶囊（默认“按邮箱”，一键切换手机 / 银行卡 / 使用者 / 代理 / 服务器）
     3. 视图开关（`矩阵` ↔ `星图`）
     4. 一键脱敏防窥开关（`Cmd/Ctrl + .`）
     5. `···` 系统收纳角标（内嵌 MCP 呼吸灯与暂存箱待审气泡）
   * 屏幕剩余 ≥ 95% 的面积纯粹留给主画布。
3. **空白即隐藏（No Empty Forms）**
   * 节点侧滑抽屉打开时，**只渲染已有数据的字段和当前节点类型最核心的 2~3 个字段**。
   * 所有冷门或扩展字段（申诉记录、API Key、登录态、代理锁、辅助地址等）必须隐藏在 `+ 添加关联/挂载项` 之后，严禁铺满空白表单。
4. **抽屉内链式瞬移（No Center Modals）**
   * **严禁**使用居中遮挡式模态弹窗（Modal Dialog）展示详情、编辑表单或导入向导。
   * 所有详情与编辑均在右侧毛玻璃 `InspectorDrawer` 内完成；点击抽屉内任意关联资产胶囊，必须在当前抽屉内原地推入目标节点视图（左上角保留 `←` 返回栈），左侧主画布始终保持锚点高亮可见。

---

## 3. 模块前端隐形折叠对照表（严禁另起炉灶）

当后续阶段需要开发 M1–M9 新能力时，**必须**按以下映射落点，禁止私自新增入口或页面：

| 模块 | 唯一合法的前端落点 |
| :--- | :--- |
| **M1 矩阵与星图** | 主画布本体（顶部开关原地切换二维矩阵与 WebGL 暗黑星图） |
| **M2 逆向加密与解锁** | 启动锁定层（1 次指纹 / 拖拽钥匙图）；`/lock` 与 `···` 菜单 |
| **M3 AI 桥接与暂存箱** | `···` 角标呼吸灯与气泡；敏感请求时屏幕角落 1 行 `JitToast` 放行条 |
| **M4 移动端离线胶囊** | 指令栏 `/export` 或 `···` 菜单导出 HTML；手机密文直接粘贴到画布触发入库 |
| **M5 智能申诉工坊** | **状态驱动**：仅当账号状态切为 `cooldown` 或 `appealing` 时，抽屉顶部才显示申诉时间轴与「生成申诉包」 |
| **M6 API/MCP 凭据** | 平台单元格抽屉底部的折叠挂载区；全画布粘贴 `.env` / `mcp.json` 自动识别 |
| **M7 登录态 JSON** | 平台单元格抽屉内的冷资产挂载行（显示 Env Lock 与绿/黄/红存活灯） |
| **M8 网络资产与导入** | Proxy/VPS/SSH 作为普通资产节点（顶部轴心切换纵览）；全画布 `Cmd/Ctrl + V` 或拖拽文件触发底部 `IngestBar` |
| **M9 本地安全哨兵** | `/scan` 触发或白名单静默监听；新凭据进暂存气泡，安全告警直接亮在对应矩阵单元格角标与抽屉顶部 1 行诊断条 |

---

## 4. 锁死技术栈与禁止依赖清单

| 维度 | 允许且强制使用 | 明确禁止 |
| :--- | :--- | :--- |
| 桌面壳与后端 | Tauri 2.0 + Rust (Edition 2021/2024) | Electron、Node.js Sidecar、Python 后端 |
| 前端框架 | Svelte 5 (Runes: `$state`, `$derived`, `$effect`) + TypeScript (strict) | React、Vue、Svelte 4 遗留 `$:` 语法、前端路由库 |
| 样式与组件 | Tailwind CSS v4 + Bits UI（无头原子组件） | Ant Design、Element Plus、Bootstrap、MUI 等老气后台 UI 库 |
| 矩阵与图谱 | TanStack Table (Virtual) + Sigma.js (WebGL) | ECharts、AntV G6 全家桶、笨重 DOM 节点连线库 |
| 数据与加密 | `argon2`, `chacha20poly1305`, `rmp-serde`, `zstd`, `zeroize` | `rusqlite`, `sqlx`, 自创底层对称加密算法, 明文 `localStorage` 存业务数据 |
| 视觉基准 | Linear / Raycast / Obsidian 暗黑质感（Deep Zinc `#09090B`、1px 低对比度微光边框、等宽字体 `JetBrains Mono` / `Geist Mono`） | 浅色高饱和度传统后台风、花哨渐变卡片、冗余阴影 |

---

## 5. 多 Agent 角色分工与文件所有权

为了防止多 Agent 并行开发产生代码冲突与幻觉，严格执行以下目录隔离：

1. **Architect Agent（契约维护者）**
   * 所有权：`AGENTS.md`、`schemas/**`、`src-tauri/tauri.conf.json`
   * 职责：冻结 JSON Schema 与 Tauri IPC 类型契约，任何跨端字段变更必须先改 `schemas/`。
2. **Rust Core Agent（离线内核开发者）**
   * 所有权：`src-tauri/src/**`
   * 职责：实现图引擎、风控规则、导入解析、加密容器、MCP Server 与安全哨兵；所有公开 IPC Command 必须附带 `cargo test` 单元测试。
3. **Svelte UX Agent（单画布体验开发者）**
   * 所有权：`src/**`
   * 职责：实现极简暗黑 UI、矩阵虚拟滚动、侧滑抽屉、指令面板与星图；优先使用 `schemas/fixtures/` Mock 数据打磨手感，严禁在前端编写加密逻辑或直接读写磁盘。
4. **Bridge / Capsule Agent（伴生端开发者，V0.8+ 激活）**
   * 所有权：`packages/browser-bridge/**`、`packages/mobile-capsule-ui/**`
   * 职责：严控插件 `< 30KB`（零网络权限）、移动端单文件 HTML 胶囊 `< 300KB`（纯原生 WebCrypto）。
5. **Judge / Reviewer Agent（冷酷验收官）**
   * 所有权：只读全仓库 + 测试脚本 `tests/**`
   * 职责：在每个 Phase 合并前执行第 6 节的强制审查，拥有一票否决权。

---

## 6. 每次提交前的强制自检清单（Judge Gate）

Agent 在声明任何工单完成（Done）前，必须在回复中逐条给出以下验证结果：

- [ ] **契约一致性**：所有数据结构与 `schemas/graph.schema.json` 及 Tauri IPC 定义 100% 匹配，无私自增删字段。
- [ ] **零外连校验**：`Cargo.toml` 与 `package.json` 中无任何外部网络请求库；代码全文检索无 `fetch(` / `reqwest` / 外部 `http://` 资源引用。
- [ ] **UI 反膨胀校验**：主界面常驻控件总数 `≤ 5`；无侧边栏、无多页面、无居中详情弹窗、无大段空白表单。
- [ ] **零明文泄漏校验**：前端 `localStorage` / `sessionStorage` 不存任何业务数据；控制台 `console.log` 不打印任何真实账号、卡号、密钥或登录态。
- [ ] **性能与构建门禁**：`cargo test` 全绿、`svelte-check` 零类型错误、无未使用的死代码或临时调试注释。