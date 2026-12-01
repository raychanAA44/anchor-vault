# Anchor Vault (mm) · 开发宪法（v4.4 · SSOT）

> **致所有 Coding Agents**：编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。  
> 唯一产品/架构/UX 权威规格真源（SSOT）位于 `D:\Obsidian\程序开发\moneymoney\00_master_outline.md`（v4.4，`CH-01`–`CH-18`）。

---

## 一、产品北极星（不可偏移）

**Anchor Vault** 是一款**纯离线优先（Zero Outbound by Default）** 的数字身份拓扑、运行时凭据与独立收件协同中枢。  
技术栈：`Tauri 2.0 (Rust Edition 2021)` + `Svelte 5 (Runes)` + `TypeScript Strict` + `Tailwind CSS v4` + `SQLCipher (WAL)` + `SHA-256 内容寻址加密冷块`。  
五大主视图：`总览` / `资产库` / `注册台` / `邮箱中枢` / `关联图谱` + 底部可拖拽 IDE 控制台（`⌘J` / `Ctrl+J`，默认 `196px`）。

---

## 二、一票否决红线（Hard Vetoes）

### 2.1 安全与网络红线
1. **严格默认零外连（Zero Outbound Network）**
   - `tauri.conf.json` CSP 锁死 `connect-src 'none'`（仅允许 Tauri 内部 IPC）。
   - 主 crate（`src-tauri/Cargo.toml`）严禁引入主动外连依赖：**禁 `reqwest`、`ureq`、`surf`、`hyper` client、`tokio-tungstenite`**。
   - **Phase 2A 受控邮箱网络隔离边界**：通用只读 IMAP 与代理通道所需的 TLS/SOCKS5 网络能力仅限独立审计 workspace crate `mail-bridge`（强制校验单邮箱 `proxy_node_id`，仅 `127.0.0.1` 本地 Proton Bridge 例外）；主 crate 始终保持 0 泛用 HTTP 依赖，默认全局关闭联网。
   - 前端 `src/**` 严禁 `fetch`、`XMLHttpRequest`、`WebSocket` 访问公网，严禁引用外部 CDN 字体/图标/脚本。
2. **SQLCipher 单真源 + 冷热物理隔离（ADR-001 明确例外）**
   - **严禁明文 SQLite 落盘**（禁 `sqlx`、`libsql`、`tauri-plugin-sql` 及未启用加密特性的 `rusqlite`）。
   - **ADR-001 明确例外**：经项目所有者批准，**唯一允许 `rusqlite`（仅限 `bundled-sqlcipher-vendored-openssl` 加密特性）** 作为 `SQLCipher (WAL)` 关系数据库封装；**7 张 CH-02 基础真相域表 + 独立 AI 零信任暂存闸表（`staging_proposals`，由 `0002_staging.sql` 引入）**为唯一权威后端真源。
   - 敏感原文（密码、完整卡号、CVV、私钥、TOTP Secret、OAuth Token、邮件原文/验证码/附件）零入关系表，统一存入独立 `SHA-256 + Zstd + XChaCha20-Poly1305` 加密冷块并按需懒加载。
   - 持有明文密钥的 Rust 结构体必须派生 `zeroize::ZeroizeOnDrop`；主口令通过 `vault.envelope`（`Argon2id` + `HKDF` 包裹随机 `RootKey`）派生子密钥。
3. **禁触碰杀毒红线（Anti-InfoStealer）**
   - 绝对禁止读取 Chrome/Edge 加密 `Cookies` SQLite，禁止调用 Windows DPAPI / Keychain。
   - 浏览器登录态仅通过 `packages/browser-bridge/`（MV3 Native Messaging stdio 管道）显式推送。
4. **AI 零信任写入闸（Zero-Trust Mutation Gate）**
   - 任何外部 Agent（MCP）、解析器、扫描器严禁直接写入主库。
   - 所有自动变更封装为提案写入 `staging_proposals`（`待审变更`），经人工审核后事务合库。

### 2.2 v4.4 五视图与桌面建筑反膨胀铁律
1. **五主视图 + 底部 IDE 控制台（Zero-Sidebar）** — 严禁左侧固定导航栏、右侧固定侧边栏、前端 Router 与居中大弹窗；详情与局部操作以抽屉/底沿控制台/原地展开承接。
2. **定高与 UI Budget 硬锁** — 顶栏锁死 `44px`（右侧功能控件严格 ≤ 5，不含主导航）、次级工具栏锁死 `40px`、表单/速拷行锁死 `32px`（行内控件 `24px`）、底栏锁死 `28px`；所有状态切换 `0px` 纵向与横向抖动（高亮统一 `box-shadow: inset 2px 0 0 var(--gold)`）。
3. **去盒子套盒子与空白隐藏** — 全屏以 `1px` 发丝线切分空间，禁多块圆角黑框堆叠、禁手风琴长折叠条、禁容器渐变与大面积毛玻璃；未填冷门扩展字段藏于 `+ 添加` 之后。

---

## 三、锁死技术栈与禁止依赖

| 维度 | 允许且强制 | 明确禁止 |
| :--- | :--- | :--- |
| 桌面壳与后端 | Tauri 2.0 + Rust (Edition 2021) | Electron、Node.js Sidecar、Python 后端 |
| 前端框架 | Svelte 5 (Runes: `$state` / `$derived` / `$effect`) + TypeScript strict | React、Vue、Svelte 4 `$:` 语法、前端路由库 |
| 样式与组件 | Tailwind CSS v4 + Bits UI（无头原子组件） | Ant Design、MUI、Bootstrap 等后台 UI 库 |
| 矩阵与图谱 | TanStack Table (Virtual) + Canvas 2D / Sigma.js (WebGL, `>1500` 节点) | ECharts、AntV G6、笨重 DOM 节点连线库 |
| 数据与加密 | `rusqlite`（**仅限 `bundled-sqlcipher-vendored-openssl`**）、`argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `rmp-serde`, `zstd`, `zeroize` | 明文 SQLite、`sqlx`, `libsql`, `tauri-plugin-sql`, 明文 `localStorage` 存业务数据 |
| 视觉基准 | 雅宋典籍排版、深渊墨金/宣纸暗金双主题（WCAG AA）、`JetBrains Mono`、**严格 0 Emoji、0 容器渐变** | 高饱和度传统后台风、花哨渐变卡片、`animate-pulse`、Unicode Emoji |

---

## 四、目录所有权（严格按角色隔离）

| 角色 | 拥有目录 | 核心职责 |
| :--- | :--- | :--- |
| **Architect / Commander** | `schemas/**`、`src-tauri/tauri.conf.json`、`src-tauri/src/ipc.rs` | 冻结 JSON Schema、迁移版本与 Tauri IPC 契约；字段变更先改 `schemas/` |
| **Rust Core Worker** | `src-tauri/src/**`（按工单白名单切分） | SQLCipher 真相表、风控引擎、加密信封与冷块、受控 MCP；IPC Command 必附 `cargo test` |
| **Svelte UX Worker** | `src/**`（按工单白名单切分） | v4.4 五主视图、底部 IDE 控制台、双主题 WCAG AA、图谱与星阵；禁前端加密或直写磁盘 |
| **Mail Bridge** (Phase 2A) | `crates/mail-bridge/**`（独立审计 workspace crate） | 受控只读 IMAP / Proton Bridge，强制绑定代理节点，与主 crate 网络隔离 |
| **Bridge Agent** (V0.8+) | `packages/browser-bridge/**`、`packages/mobile-capsule-ui/**` | 插件 `<30KB` 零网络权限；移动端单文件 HTML `<300KB` |
| **Judge / Red-Team** | 只读全仓库 + `tests/**` | 每 Phase 关口执行跨家族异构审查，拥有一票否决权 |

---

## 五、提交前强制自检清单（Judge Gate）

声明任何工单完成前，逐条验证：

- [ ] **契约一致性**：数据结构与 `schemas/ch02/*.schema.json`、`0001_ch02.sql` / `0002_staging.sql` 及 `src-tauri/src/ipc.rs` 100% 匹配。
- [ ] **零外连校验**：主 `Cargo.toml` / `package.json` 无外部网络请求库；`src/**` 零 `fetch(` / `XMLHttpRequest` / `WebSocket`；`tauri.conf.json` CSP 保持 `connect-src 'none'`。
- [ ] **UI 反膨胀与定高**：五主视图 + 底部 IDE 控制台符合 `44/40/32/28px` 定高、0px 抖动、0 Emoji、0 容器渐变、0 盒子套盒子、双主题 WCAG AA。
- [ ] **零明文泄漏**：仓库零 `vault.master`/`*.avh`/`*.db`/`*.envelope`/`.env`；`localStorage` 不存业务数据；`console.log` 不打印账号/密钥/卡号。
- [ ] **构建与测试门禁**：`cargo check --manifest-path src-tauri/Cargo.toml` 零错误零警告、`cargo test --manifest-path src-tauri/Cargo.toml --lib` 稳定全绿、`pnpm exec svelte-check --tsconfig ./tsconfig.json` 零错误。

---

## 六、SSOT 规格真源快速导航

唯一权威资料库：`D:\Obsidian\程序开发\moneymoney\`

| 文件 | 用途 |
| :--- | :--- |
| `00_master_outline.md` | v4.4 总纲与 Agent 路由矩阵（首先阅读） |
| `01_architecture_ux_terminology.md` (CH-01) | 频率分层、五主视图架构、视觉定高标准、双语术语 |
| `02_data_model_fields.md` (CH-02) | 正交数据模型、随卡账单单事实源、7 张真相表与全品类字段表 |
| `03_five_primary_views.md` (CH-03) | 五大视图深度 UX 交互规格（含独立 `邮箱中枢`） |
| `04_ide_console_mcp_engine.md` (CH-04) | 底部 IDE 控制台 3 标签、7 态 FSM 与 MCP 双向协同 |
| `06_visual_aesthetics_rules.md` (CH-06) | 视觉美学体系、Design Tokens、双主题 WCAG AA 变量 |
| `07_delivery_roadmap_dod.md` (CH-07) | Phase 1~4 分阶段 DoD 验收标准 |
| `14_encryption_lockscreen_key_mgmt.md` (CH-14) | Argon2id 信封、冷块、锁屏、密钥管理与 FTS5 边界 |
| `18_gap_audit_summary.md` (CH-18) | 跨版本审查遗漏点补全汇总 |
| `UX预览/mm4.4..html` / `注册区.html` / `邮件区.html` | v4.4 可运行 HTML 视觉参照骨架 |
