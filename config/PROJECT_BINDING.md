# 项目绑定与目录隔离契约（Anchor Vault / mm）

> 更新：2026-11-26 ｜ 依据：单仓全生命周期开发 + V2.1 确定性协作体系（参考 `PMOffice` 架构）。

---

## 一、工作区绑定与目录所有权（Directory Ownership）

本工作区为**单仓一体式开发与协作中枢**（PM 控制面与源码同仓，`commander` 与 `ux-lead` 并行开发时通过独立 git worktree 如 `.worktrees/be-core` / `.worktrees/fe-ux` 物理隔离）：

| 角色 | 写入授权目录 | 绝对禁止写入 | 核心职责 |
| :--- | :--- | :--- | :--- |
| **PM (`oca-pm`)** | `state/`、`docs/`（除契约冻结文件外）、`planning/`、`requests/`、`artifacts/intents/`、`reviews/`、`PROGRESS.md` | `src-tauri/**`、`src/**`、`packages/**`、`schemas/**` | 阶段规划、目标锚点、`flowctl intake`、产品签收；不改代码、不代人类签收 |
| **Scrum 副手 (`oca-scrum` / `researcher`)** | `rfcs/`、`contracts/*.contract.json`（草案）、`docs/`（调研） | `src-tauri/**`、`src/**`、`packages/**` | 竞品/知识库调研、契约草拟、反骨架审计 |
| **`commander` (`be-core` · Architect + Rust Core)** | `schemas/**`、`src-tauri/**`、`scripts/**`（经审核） | `src/**`（前端 UI）、`docs/specs/**`（擅改未批需求） | 冻结 JSON Schema 与 IPC 契约；实现图引擎、风控、解析器、加密壳、MCP、哨兵与 `cargo test` |
| **`ux-lead` (`fe-ux` · Svelte UX)** | `src/**`、`index.html`、`package.json`、`tailwind.config.*`、`tsconfig.json` | `src-tauri/src/**`、`docs/specs/**` | 单画布暗黑 UI、虚拟滚动矩阵、侧滑抽屉链式瞬移、指令栏、星图；禁前端加密/写磁盘/外连 |
| **Bridge / Capsule (`dev-worker` / `ux-worker` 专项)** | `packages/browser-bridge/**`、`packages/mobile-capsule-ui/**` | `src-tauri/src/crypto/**`、`schemas/**` | V0.8+ `<30KB` 无网络插件；V1.0 `<300KB` 离线 HTML 胶囊 |
| **`judge` / `pm-reviewer`** | `reviews/**`、`tmp/judge_probes/**`；`tests/**`（只读全仓 + 独立验收测试） | 任何 `src-tauri/src/**`、`src/**` 业务源码 | 动工前碰撞；Phase 合并前 Judge Gate 硬审，一票否决权 |

---

## 二、保护区与冻结清单（L3 `arch` 架构道门禁）

以下文件/边界在对应工件落地后自动受 `scripts/verify_freeze_list.py` 与 `scripts/gate_l0.py` 保护；未经 `tier: arch` + `boss_freeze_override_token` + `pm-reviewer` 前置审计，禁止普通切片擅改：

### 1. 环境与协作基线冻结（立即可用）
- `AGENTS.md`（总控一页宪法）
- `config/PROJECT_BINDING.md`（本绑定清单）
- `config/schemas/*.schema.json`（V2.1 总线 9 大校验 Schema）
- `docs/00-全局开发红线与多Agent协作契约.md`（Anchor Vault 硬红线源文档）
- `agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md`（V0.1→V1.0 产品总纲）
- `.claude/settings.json`（权限硬锁配置）

### 2. Anchor Vault 核心契约与安全边界（`WO-001` 起逐步落盘后受硬锁）
- `schemas/graph.schema.json`（图模型与冷热分离唯一事实源）
- `src-tauri/tauri.conf.json` 中的 `security.csp`（必须恒含 `connect-src 'none'`）
- `src-tauri/Cargo.toml` / `package.json` 网络依赖黑名单（严禁 `reqwest`/`ureq`/`surf`/`hyper` client/`tokio-tungstenite`/axios/socket.io 等）
- `src-tauri/src/core/storage.rs`（或 `VaultStorage` Trait 定义文件，落地后纳入符号保护）
- `src-tauri/src/crypto/**`（V0.5 落地后的加密原语与 `zeroize` 清零边界）

> 说明：在 `WO-001` 尚未创建 `schemas/graph.schema.json` 与 `src-tauri/` 前，`verify_freeze_list.py` 仅对已存在基线与红线违规扫描（存在即严查，未创建不报错但标记 `scaffold_pending`）。

---

## 三、开发阶段守界（Phase 1 · V0.1 首期严格边界）

依据 [Phase 1 开发工单](docs/specs/Phase1-V0.1-开发工单与接口契约.md)：
- **本期范围**：`WO-001` ~ `WO-008`（工程骨架 + CSP 零外连 + Schema/Fixtures + 内存图引擎 + `PlainSandboxStorage` + Excel/CSV/粘贴解析 + `Staging Inbox` + 44px 顶栏 5 控件 + 全局脱敏 + 虚拟矩阵 + 侧滑抽屉 4 跳瞬移 + 前后端联调与 Judge 验收）。
- **本期严禁提前偷做**：Argon2/隐写加密与指纹解锁（留 V0.5）、Sigma.js WebGL 星图（留 V0.2，顶部星图按钮先置灰标 `V0.2`）、MCP Server（留 V0.8）、本地扫描器（留 V0.8）、移动端 HTML 胶囊（留 V1.0）。

---

## 四、知识库必查策略

- **核心参考 Vault**：`程序开发`（项目专库 `D:\Obsidian\程序开发\moneymoney\`）、`产品经理`、`设计库`、`AI信息库`（通过 `obsidian-kb` MCP 定向检索，单次读取 `≤ 150` 行，每次任务最多抽读 3 篇锚点，严禁整库盲扫）。
- **检索与同步纪律**：架构选型或 UX 重制前先扫 [state/KB_INDEX.md](state/KB_INDEX.md) 并派 `researcher`（`opencode` `oc/hy4-flash-free#high`）取证；阶段文档变动后运行 `python -X utf8 scripts/sync_to_kb.py` 同步至 `D:\Obsidian\程序开发\moneymoney\` 并调用 `kb_sync(lib="程序开发")`。
