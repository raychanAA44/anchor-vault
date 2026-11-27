# 多 Agent 协作规则（Anchor Vault V2.1 · Anti CLI + OpenCode CLI 工程版）

> 本文档是 `moneymoney` 工作区的**唯一协作规则真源（SSOT）**，禁用 Orca，全部由 **Antigravity 客户端** 调起 **`agy` CLI** 与 **`opencode` CLI**（经 `scripts/role_launcher.py` 隔离配置 + Watchdog），配合 `scripts/flowctl.py` + `flow.db`（WAL + CAS 状态机）驱动。

---

## 一、核心原则（V2.1 四支柱）

1. **单一真相源（SSOT）**：
   - 任务状态、成对合流批次（`batch_id`）、文件互斥租约（`file_leases`）与进程心跳（`runtime_processes`）收口于 `flow.db`；
   - 符号指纹收口于 `.agent/02_CODE_MAP.md` 与 `.agent/01_ACTIVE_STATE.md`；
   - 知识库镜像同步至 `D:\Obsidian\程序开发\moneymoney`（由 `scripts/sync_to_kb.py` 与 `obsidian-kb` `kb_sync` 维护）。
2. **物理总线强校验**：
   - 跨角色交接物采用 `config/schemas/*.schema.json` 强校验 JSON；
   - 所有状态变更经 `python -X utf8 scripts/flowctl.py` 写入 `flow.db`，**严禁手改库**。
3. **双 CLI 协同 + 固定模型分工（不用 Orca）**：
   - **Antigravity 客户端（主控 / PM）**：用 `invoke_subagent` 做本地轻量协调，通过 `scripts/role_launcher.py launch`（或直调 `agy` / `opencode run`）拉起外部工作流与隔离终端；
   - **指挥 (`commander`)** → **`agy` CLI**：`gemini-4-hydrogen-xhigh`（高阶架构决策、契约签核、Rust Core 总控与路线重制）；
   - **UX (`ux-lead` / `ux-worker`)** → **`opencode` CLI**：`oc/muse-spark-1.3-contributor#xhigh`（Svelte 5 单画布 UI、虚拟滚动矩阵、抽屉瞬移）；
   - **施工 Worker (`dev-worker`)** → **`opencode` CLI**：`oc/deepseek-v4.1-flash#max`（Rust Core / Tauri IPC / 测试切片实现）；
   - **调研 (`researcher` / `scrum-researcher`)** → **`opencode` CLI**：`oc/hy4-flash-free#high`（**仅限调研与 KB/竞品取证，严禁用于指挥或业务写码**）；
   - **异构红队 (`judge` / `pm-reviewer`)** → **`agy` CLI** Solo 只读（`gemini-4-neon-xhigh` / `gemini-4-hydrogen-xhigh`，`--mode plan`，禁派子代理）。
4. **物理隔离与 Worktree 并行**：
   - 后端与前端双线通过 git worktree（`.worktrees/be-core` / `.worktrees/fe-ux`）与 `file_leases` 互斥锁隔离；
   - `role_launcher.py` 为每次 OpenCode CLI 派发在 `tmp/run_configs/` 生成独立配置并注入 `OPENCODE_CONFIG` / `OPENCODE_CONFIG_CONTENT`，严禁覆写仓库 `opencode.json`。

---

## 二、全员角色与双平面职责矩阵

| 平面 | 角色 | CLI 载体与锁定模型 | 核心职责与写域边界 |
| :--- | :--- | :--- | :--- |
| **决策层** | **人类老板** | Anti 客户端 | 提意图、关键分叉拍板、冻结区特批、最终签收合并 |
| **轨道 A** | **PM (`oca-pm`)** | Anti 客户端 (`gemini-4-neon`) | 10 行《目标锚点》、定车道、`flowctl intake`、产品验收；禁写 `src-tauri/`/`src/` |
| **轨道 A** | **调研 (`researcher` / `scrum-researcher`)** | **`opencode` CLI (`oc/hy4-flash-free#high`)** | KB/竞品/依赖调研、契约草案与反骨架审计；源码仓零写入 |
| **轨道 B** | **`commander`** (Architect + Rust 总控) | **`agy` CLI (`gemini-4-hydrogen-xhigh`)** | 签核契约（`contract-ack`）、`schemas/**` 与 `src-tauri/**` 技术路线、拆片并派发 `dev-worker` / `precheck` |
| **轨道 B** | **`ux-lead`** (Svelte 5 UX 指挥) | **`opencode` CLI (`oc/muse-spark-1.3-contributor#xhigh`)** | 单画布反膨胀总负责、`src/**` 体验路线重制、派发 `ux-worker`、提交 Additive-Only `contract-patch` |
| **轨道 B** | **`dev-worker`** (工程施工) | **`opencode` CLI (`oc/deepseek-v4.1-flash#max`)** | 承接白名单切片施工（Rust Core / IPC / 单测 / 联调脚本），禁二次派发 |
| **轨道 B** | **`ux-worker`** (界面施工) | **`opencode` CLI (`oc/muse-spark-1.3-contributor#xhigh`)** | 承接 Svelte 5 / Tailwind v4 / Bits UI 界面与交互切片 |
| **轨道 B** | **`precheck` / `quick-review`** | **`opencode` CLI (`oc/beam-free#max`)** | 合并前只读 Diff 预审、外连与反造假初筛 |
| **轨道 B** | **`doc-worker`** | **`opencode` CLI (`oc/hy4-flash-free#high`)** | 活文档与 `D:\Obsidian\程序开发\moneymoney` 同步（禁改源码与测试） |
| **轨道 B** | **`judge`** (红队终审) | **`agy` CLI (`gemini-4-neon-xhigh`, Solo)** | 两段碰撞 + Anchor Vault Judge Gate 验收（`edit: deny`），探针落 `tmp/judge_probes/` |
| **轨道 B** | **`pm-reviewer`** (架构审计) | **`agy` CLI (`gemini-4-hydrogen-xhigh`, Solo)** | L3 `arch` 冻结区前置审阅 & 每 3 个 Feature 全景校准审计 |

---

## 三、任务三级快慢车道与五段流水线

1. **三级车道**：`micro`（`≤ 2` 文件/零契约/零冻结）| `feature`（标准双端 + 契约签核 + `file_leases` + 异构 `judge`）| `arch`（触碰冻结区 + 老板特批 + `pm-reviewer` 前置）。
2. **五段流**：① `intake` 入库 → ② `contract-ack` + `submit-spec` → ③ `query-back`（上限 2 次）→ ④ `submit-ticket` + `acquire-leases` → ⑤ `run-l0`（上限 3 次）→ `submit-judge`（驳回上限 2 次）→ `approve --action merge` + `code_map_gen.py` + `sync_to_kb.py`。

---

## 四、双 CLI 派发与隔离纪律

1. **禁止使用 Orca**：严禁调用 `orca` CLI 或写入 `orchestration.db`；全部后台隔离执行走 `scripts/role_launcher.py launch`（原生支持 `agy` 与 `opencode`）或直接运行 `agy -p` / `opencode run`。
2. **`agy` CLI 规则**：
   - `commander` 使用 `--model gemini-4-hydrogen-xhigh --mode accept-edits --output-format json`（多目录加 `--add-dir`）；
   - `judge` / `pm-reviewer` 使用 `--mode plan`（只读禁止改代码）；
   - `agy` 自动加载工作区 `.agents/skills` 与全局 `~/.gemini/antigravity-cli/skills`，并已挂载 `obsidian-kb` MCP。
3. **`opencode` CLI 规则**：
   - 继承全局白名单（禁 `opencode` / `ollama` / `ollama-cloud` 渠道）；
   - 通过 `--model provider/model#variant` 或隔离配置指定档位（`oc/muse-spark-1.3-contributor#xhigh` / `oc/deepseek-v4.1-flash#max` / `oc/hy4-flash-free#high`）；
   - Python 一律 `python -X utf8`；Worktree 切换前先确保干净 `HEAD` 提交。
