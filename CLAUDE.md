# CLAUDE.md · 跨客户端入口（v7.4 · Schema v12 · `RD-20261224-02` SSOT 对齐）

本工作区（`moneymoney` / **Anchor Vault**）的唯一工程与产品入口真源为：
1. [AGENTS.md](AGENTS.md) —— 仓库级开发宪法（v7.0 / `LATEST_SCHEMA_VERSION = 12` / `234` 条 `vault_*` IPC，零孤儿 / 单源 `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` / `11/11` `# ALLOW_V4_NET:` / Coding Shield 163 条规则 + `.avignore` + `prompt-submit` / `exec.http` 三维 ACL + `http_acl_rules` 持久化（`ADV-20`） / 锁外网络 I/O / Fail-Closed / IDE MCP 双项目约定）。
2. [src/AGENTS.md](src/AGENTS.md) —— 前端 UX 与视觉铁律（`SPEC v7.0` + `M00 v1.3` + `M01 v6.1`：定高 `44/40/32/28px`、0px 抖动、0 Emoji、0 `backdrop-blur`、双主题 WCAG AA、Wave R5 嵌位）。
3. `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\` —— **v7.0 唯一权威产品与架构规格真源（SSOT）**，裁决顺序：`SPEC.md (v7.4)` $>$ `ARCHITECTURE.md (v2.4)` $>$ `M00 (v1.3)` / `M01 (v6.2.4)` / `M02 (v3.4)` / `M04 (v4.4)` / `M05 (v4.2.3)` / `M06 (v1.1.3)` $>$ `impl_contracts/`（严格 3/3 封顶：`M02 v1.6` / `M01 IPC v1.7` / `M03–M05 v1.4`）；研发修订总簿见 `D:\Obsidian\程序开发\moneymoney\80-研发\README.md`（现行 `RD-20261224-02`）。
4. `D:\租界\一号大楼\AVOffice\config\COLLABORATION_RULES.md` —— 多 Agent 协作规则（V2.3）与当前运行态 `AVOffice/state/CURRENT.md`。
5. [apps/mobile/README.md](apps/mobile/README.md) —— 移动端单仓与双端原生壳总览（`apps/mobile/` 前端、`android-native/`、`ios-native/`、`crates/anchor-mobile-ffi` C-ABI v2 9 符号、16KB 门禁与诚实 `UNVERIFIED` 边界）。

> **绝对红线（2026-12-24 现行）**：生产主干为 **`master`（对齐 `origin/master`，现处 `v2.5.0 GA` 五步止血收口期）**；严禁在主仓直接修改 `master`，一切工单均须基于最新 `master` 开切 `.worktrees/<slice>` 隔离工作树，经全量门禁与独立 `judge` 复核后 `--no-ff` 合流并清理工作树。

---

## 模型角色分工与双 CLI 规范（对齐 `AVOffice/config/role_presets.json`）

- **PM 总控**：Antigravity 主会话，负责目标锚点、分叉拍板与阶段验收；不直接写业务代码。
- **技术指挥 (`commander`)**：主 **`agy` CLI** · `gemini-4-hydrogen-xhigh`（备 OpenCode · `oc/deepseek-v4.1-flash#max`），负责方案碰撞、契约冻结、写域隔离拆单与合并验收。
- **UX 指挥 / 施工 (`ux-lead` / `ux-worker`)**：**`opencode` CLI** · `oc/muse-spark-1.3-contributor#xhigh`，守护 M00/M01 交互物理、四主导航与双主题 WCAG AA。
- **工程 Worker (`dev-worker`)**：**`opencode` CLI** · `oc/deepseek-v4.1-flash#max`（限流兜底 `oc/hungerg-free#max` / `oc/beam-free#max`），承接 Rust / SQLCipher / IPC / 密码学 / 单测白名单切片。
- **调研 / 文档 (`researcher` / `doc-worker`)**：**`opencode` CLI** · `kwsa/oc/deepseek-v4.1-flash#high`（严禁写业务源码；已全局弃用 HTTP 400 的 `oc/hy4-flash-free`）。
- **代码预审 (`precheck` / `quick-review`)**：**`opencode` CLI** · `oc/beam-free#max`，合并前只读 Diff 预审、零外连与反造假初筛。
- **异构红队 (`judge` / `pm-reviewer`)**：主 **`agy` CLI** Solo 只读（`gemini-4-neon-xhigh` / `gemini-4-hydrogen-xhigh`，`--mode plan`，禁子代理）；`judge` OpenCode 备选为 `youzi/gpt-6.2-sol#max`。

---

## 铁律摘要

- **默认零外连 + 11/11 出网守恒 + 单真源加密落盘**：`tauri.conf.json` CSP 锁死 `default-src 'self'; connect-src 'none'`；全仓严禁引入 `reqwest` / `hyper` / `ureq` / `surf` / `tokio`；受控出网精确守恒 **`11/11` `# ALLOW_V4_NET:`**（`src-tauri/src/core/` 6 + `crates/mail-bridge/src/` 5）；唯一允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`（`LATEST_SCHEMA_VERSION = 12`，`0011_passkeys_and_http_acl.sql` + `0012_share_travel_spend_guard.sql` 已实装封板）+ `cold/` 加密冷块；前端 `src/**` 永远严禁 `fetch` / `XMLHttpRequest` / `WebSocket` / 明文 `localStorage`。`packages/browser-bridge` 双门禁体量红线：**`28,355 B / 28,494 B (MAX_TARGET, 余 139 B) / 30,720 B`**（`verify.mjs` 0 violations）。
- **锁外网络 I/O + 默认 Fail-Closed**：严禁在 `VaultRuntime::with_session` 持锁期间执行同步网络 I/O；本地命名管道（`anchor-vault-mcp` / `anchor-vault-native`）、`--coding-guard` Hook 与反 SSRF 默认 Fail-Closed；`--inject-env` / `exec.cli` 强制环境变量洁净室 + Windows Job Object 进程树强杀 + 4 编码反回显。
- **v7.0 四主导航 + 全局速录 + 底部数字助手**：顶栏单档案切换 + **`首页 / 资产[目录·账本·关联] / 注册 / 邮箱`** + **`+ 速录`** + 一键锁定 + 底部非阻塞数字助手（`⌘J` / `Ctrl+J`，内含 MCP 宿主 / 联网沙盒 / AI 模型 / 平台政策 / Coding Shield 等控制面）；`待审变更` 为外部与自动写入唯一闸门；`0` Unicode Emoji、`0` `backdrop-blur`、`0` `transition: all`、`0` 假数据冒充落盘。
- **移动端 Wave R7 收编与双端原生壳**：`apps/mobile/`（Svelte 5 + Vite 单仓，3+1 药丸底坞，0 `localStorage`，`@shared/*` 单源别名，`mobile:dev` / `mobile:build` / `mobile:check`）；`apps/mobile/android-native/`（Android 16 Kotlin/JNI，StrongBox 优先 / TEE 降级，`scripts/verify-android-16kb.ps1` 校验 3/3 `PT_LOAD` `Align >= 0x4000` + 9/9 符号）与 `apps/mobile/ios-native/`（iOS Swift AutoFill 壳，Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 零 iCloud 同步 + App Group `autofill_index.enc <= 10 MiB`，`< 10 MB` 扩展，零网络 / 零口令 KDF / 零 SQL 引擎）；共享 `crates/anchor-mobile-ffi` C-ABI v2 9 导出符号，Rust 输出缓冲必须配对 `av_mobile_free_buffer` 原地零化；全仓 `# ALLOW_V4_NET:` 维持 `11/11`；Swift 编译与 iOS 真机运行标 `UNVERIFIED on Windows host (macOS + Xcode Required)`。
- **IDE MCP 约定**：本仓与 OCA 仓共用单 RustRover 实例，调用任何 IDE MCP 工具必显式传 `projectPath = D:\租界\一号大楼\idea\moneymoney`，并与 OCA 错峰构建。
