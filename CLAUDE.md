# CLAUDE.md · 跨客户端入口（v7.7 · v2.6.0 · Schema v12 · `RD-20261229-01` SSOT 对齐）

本工作区（`moneymoney` / **Anchor Vault**）的唯一工程与产品入口真源为：
1. [AGENTS.md](AGENTS.md) —— 仓库级开发宪法（`v7.7` / `v2.6.0` / `LATEST_SCHEMA_VERSION = 12` / **`239/239`** 条 `vault_*` IPC / 单源 `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` / **`11/11`** `# ALLOW_V4_NET:` / 5 成员 Workspace + 独立侧车 `anchor-mcp-bridge 917,504 B` / `verify-ssot-parity.ps1` `10/10` / IDE MCP 双项目约定）。
2. [src/AGENTS.md](src/AGENTS.md) —— 前端 UX 与视觉铁律（`SPEC v7.7` + `M00 v1.3+` + `M01 v6.2.7`：四主导航、0 Emoji、0 `✓`、0 `backdrop-blur`、`AnchoredSelect`、`M00` 微光白名单与 `verify-desktop-ux.mjs`）。
3. `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\` —— **唯一权威产品与架构规格真源（SSOT）**，裁决顺序：`SPEC.md (v7.7)` $>$ `ARCHITECTURE.md (v2.7)` $>$ `M00 (v1.3+)` / `M01 (v6.2.7)` / `M02 (v3.5)` / `M04 (v4.5)` / `M05 (v4.3.2)` / `M06 (v1.1.4)` $>$ `impl_contracts/`（严格 3/3 封顶：`M02 v1.7` / `M01 IPC v1.9` / `M03–M05 v1.5`，与本仓 `docs/impl_contracts/` 逐字节一致）；研发修订总簿见 `D:\Obsidian\程序开发\moneymoney\80-研发\README.md`（现行 **`RD-20261229-01` / `RD08`**）。
4. `D:\租界\一号大楼\AVOffice\config\COLLABORATION_RULES.md` —— 多 Agent 协作规则（V2.3+）与当前运行态 `AVOffice/state/CURRENT.md`。
5. [apps/mobile/README.md](apps/mobile/README.md) —— 移动端单仓与双端原生壳总览（`apps/mobile/`、`android-native/`、`ios-native/`、`crates/anchor-mobile-ffi` C-ABI v2 9 符号、16 KB 门禁与诚实 `UNVERIFIED` 边界）。

> **绝对红线（2026-12-29 现行）**：生产主干为 **`master`（对齐 `origin/master`，现处 `v2.6.0` 外部终验放行与 `v2.6.1` P2 清债窗）**；严禁在主仓直接修改 `master`，一切工单均须基于最新 `master` 开切 `.worktrees/<slice>` 隔离工作树，经全量门禁与独立只读复核后 `--no-ff` 合流并清理工作树。

---

## 模型角色分工与双 CLI 规范（100% 对齐 `AVOffice/config/role_presets.json`）

- **PM 总控**：Antigravity 主会话，负责目标锚点、分叉拍板与阶段验收；不直接写业务代码。
- **技术指挥 (`commander`)**：主 **`agy` CLI** · `gemini-4-hydrogen-xhigh`（备 OpenCode · `op/deepseek-v4.1-flash-1214#xhigh` / `op/kimi-k3.2-flash#xhigh`），负责方案碰撞、契约冻结、写域隔离拆单与合并验收。
- **UX 指挥 / 施工 (`ux-lead` / `ux-worker`)**：**`opencode` CLI** · `op/deepseek-v4.1-flash-1214#xhigh`（备 `op/kimi-k3.2-flash#xhigh` / `op/deepseek-v4.1-flash-eco-1214#xhigh`），守护 M00/M01 交互物理、四主导航与双主题 WCAG AA。
- **工程 Worker (`dev-worker`)**：**`opencode` CLI** · `op/deepseek-v4.1-flash-1214#xhigh`（备 `op/deepseek-v4.1-flash-eco-1214#xhigh` / `op/kimi-k3.2-flash#xhigh`），承接 Rust / SQLCipher / IPC / 密码学 / 单测白名单切片。
- **调研 / 文档 (`researcher` / `doc-worker`)**：**`opencode` CLI** · `op/deepseek-v4.1-flash-eco-1214#high`（备 `agy` `gemini-3.8-flash-high` / `op/deepseek-v4.1-flash-1214#xhigh`；严禁写业务源码）。
- **代码预审 (`precheck` / `quick-review`)**：**`opencode` CLI** · `op/deepseek-v4.1-flash-1214#xhigh`（`precheck`）/ `op/deepseek-v4.1-flash-eco-1214#xhigh`（`quick-review`），合并前只读 Diff 预审、零外连与反造假初筛。
- **异构红队 (`judge` / `pm-reviewer`)**：主 **`agy` CLI** Solo 只读（`gemini-4-neon-xhigh` / `gemini-4-hydrogen-xhigh`，`--mode plan`，禁子代理）；`judge` OpenCode 备选为 `youzi/gpt-6.2-sol#max`。

> 所有 OpenCode CLI 派发由 `AVOffice/scripts/role_launcher.py` 经 `~/.opencode-cli` 隔离配置自动归一化 `kswa/` 渠道；严禁回流已全局停用的旧渠道与误拼前缀。

---

## 铁律摘要

- **默认零外连 + `11/11` 出网守恒 + 单真源加密落盘**：CSP 锁死 `default-src 'self'; connect-src 'none'`；全仓禁引入 `reqwest` / `hyper` / `ureq` / `surf` / `tokio`；受控出网精确守恒 **`11/11` `# ALLOW_V4_NET:`**；唯一允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`（`Schema v12` + `_meta('iso4217_jpy_minor_v1')`）+ `cold/` 加密冷块（含 `v6.rs` 与 `essentials`）；前端严禁 `fetch` / `XMLHttpRequest` / `WebSocket` / 明文 `localStorage` / `{@html`。`packages/browser-bridge` 双门禁体量红线：**`28,235 B / 28,494 B (MAX_TARGET, 余 259 B) / 30,720 B`**（`2.6.0`，`0 violations`）。
- **独立侧车 + 锁外网络 I/O + 默认 Fail-Closed**：`crates/anchor-shield-core` + 独立 `crates/anchor-mcp-bridge`（`917,504 B`，7 标志，10 工具 Coding Shield，Git `pre-commit` 前置 Fail-Closed + CRLF 还原，Windows 尾点/ADS Shell 阻断）；严禁在 `VaultRuntime::with_session` 持锁期间执行同步网络 I/O。
- **自动化防漂移门禁**：合流前必过 `verify-ssot-parity.ps1`（`10/10`）、`pnpm run ux:check:desktop`、`pnpm run ux:check:mobile`、双端 `check/build` 与全工作区 `cargo test --workspace --locked`（基线 `897/0/2`）。
- **移动端单仓与双端原生壳**：`apps/mobile/` + `android-native/`（`useAndroidX=false`，`ps16k :autofill 7,228 KB < 10 MiB`，12 组 JVM）+ `ios-native/` + `crates/anchor-mobile-ffi`（C-ABI v2 `9/9`）；物理 ARM64 16 KB 真机与 macOS/iOS 维持诚实 `UNVERIFIED`。
- **IDE MCP 约定**：本仓与 OCA 仓共用单 RustRover 实例，调用任何 IDE MCP 工具必显式传 `projectPath = D:\租界\一号大楼\idea\moneymoney`，并与 OCA 错峰构建。
