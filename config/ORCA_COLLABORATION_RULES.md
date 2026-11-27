# Orca / OpenCode 多 Agent 协作规则（Anchor Vault V2.1 工程落地版）

> 本文档是 `moneymoney` 工作区的**唯一协作规则真源（SSOT）**，以 [PROJECT_BINDING.md](PROJECT_BINDING.md)（目录所有权与冻结区）、[role_presets.json](role_presets.json) + `scripts/role_launcher.py`（隔离配置注入 + Watchdog）、`scripts/flowctl.py` + `flow.db`（WAL + CAS 状态机）为工程底座。

---

## 一、核心原则（V2.1 四支柱）

1. **单一真相源（SSOT）**：
   - 任务状态、重试计数、成对合流批次（`batch_id`）、文件互斥租约（`file_leases`）与进程心跳（`runtime_processes`）收口于 `flow.db`；
   - 物理结构与符号指纹收口于 `.agent/02_CODE_MAP.md`（`scripts/code_map_gen.py` 刷新）与 `.agent/01_ACTIVE_STATE.md`（投影自 `flow.db`）；
   - 契约真源收口于 `contracts/` 与应用 `schemas/`；产品总纲冻结于 `agentsplan/`；阶段断点同步于 `state/CURRENT.md`。
2. **物理总线强校验，废弃自由文本传话**：
   - 跨角色交接物全部采用强 Schema 校验的 JSON 文件（`config/schemas/*.schema.json`）；
   - 所有状态变更经由 `python -X utf8 scripts/flowctl.py` 写入 `flow.db`（CAS 乐观锁），**严禁 Agent 直接写库**；Schema 校验失败由原角色原地修正（上限 2 次）。
3. **确定性托底，异构模型防盲区**：
   - 机械状态流转、API 降级链（`role_launcher.py`）、动态端口/冷启动 Test Harness（`test_harness.py`）、看门狗强杀（`kill_process_tree.py`）与物理门禁（`gate_l0.py` + `verify_freeze_list.py` + `anti_mock_audit.py`）全部由确定性 Python 脚本执行；
   - 规划/重编译（后端/Rust `oc/deepseek-v4.1-flash MAX`，前端/Svelte `oc/muse-spark-1.3-contributor XHIGH`，Free Worker `oc/hungerg-free` / `oc/beam-free`，**`oc/hy4-flash-free` 仅限文档/调研，严禁用于指挥或工程**）与独立终审（`judge` Tier 0 `gemini-4-neon` / 备选 `youzi/gpt-6.2-sol MAX`、`pm-reviewer` `gemini-4-hydrogen-xhigh`）采用异构模型族。
4. **业务热路径与组织保障解耦**：
   - 施工侧（`commander` / `ux-lead` / `dev-worker` / `ux-worker`）在互斥租约与独立 git worktree（如 `.worktrees/be-core`、`.worktrees/fe-ux`）并行推进；
   - 运维巡检（`ops_hygiene.py` / `orca_watchdog.py`）与文档整理（`doc-worker` / `doc-collect`）不阻塞主施工线。

---

## 二、全员角色与双平面职责矩阵

| 所属平面 | 角色名称 | 运行载体 / 模型 | 核心职责与权限边界 | 触发与协作机制 |
| :--- | :--- | :--- | :--- | :--- |
| **最高决策层** | **人类老板** | Orca App / `artifacts/inbox/` | 提业务目标、关键分叉拍板、冻结区特批、全景校准、最终签收合并 | 通过 `flowctl approve` 或指令拍板 |
| **战略与探针面（轨道 A）** | **PM（产品总控）** | Antigravity (`gemini-4-neon`) | 输出 10 行《目标锚点》、定任务车道（`micro`/`feature`/`arch`）、`flowctl intake` 入库、回应 `query-back`、产品验收 | 不写 `src-tauri/`/`src/` 业务源码，不亲自逐文件复核代码 |
| **战略与探针面（轨道 A）** | **Scrum 副手 / `researcher`** | Antigravity / OpenCode (`oc/hy4-flash-free`) | 深研与契约草拟：`contracts/*.contract.json` + 竞品/知识库取证；合并后异步排查短板投 `rfcs/` | 源码仓零写入 |
| **施工与验收面（轨道 B）** | **`commander`** (`be-core`) | OpenCode (`oc/deepseek-v4.1-flash MAX`；兜底 `hungerg-free`/`beam-free`，禁 `hy4`) | **Architect + Rust Core 指挥官**：签核契约（`flowctl contract-ack`）、维护 `schemas/**` 与 `src-tauri/**` 路线重制与原子切片；并发派 `dev-worker`/`hungerg-worker`/`explore`/`precheck` | 契约签核后接单；独占后端文件租约与 `be-core` worktree |
| **施工与验收面（轨道 B）** | **`ux-lead`** (`fe-ux`) | OpenCode (`oc/muse-spark-1.3-contributor XHIGH`；兜底 `deepseek-v4.1-flash`/`hungerg-free`/`beam-free`，禁 `hy4`) | **Svelte 5 单画布体验指挥官**：守死 `Zero-Sidebar` / `≤5 控件` / `空白即隐藏` / `抽屉瞬移`；维护 `src/**` 路线重制与切片；视觉/UI 优先派 `ux-worker`，支持 **Additive-Only** 契约增量补丁（`flowctl contract-patch`） | 基于签核契约 + `mock_vault_v01.json` 并行施工；独占前端租约与 `fe-ux` worktree |
| **施工与验收面（轨道 B）** | **`judge`**（异构红队） | Antigravity (`gemini-4-neon`)；T1 `youzi/gpt-6.2-sol MAX` | 终审碰撞官 + 首席用户体验官：`edit: deny` + **Solo 硬锁（禁派子代理）**；执行 Anchor Vault Judge Gate（零外连、5 控件、无弹窗/无侧栏、无明文存储、`cargo test` + `svelte-check`），输出 `JUDGE-xxx.json` | 动工前碰撞 + `STAGING_INTEGRATION` 且 L0 全绿后唤醒；探针落 `tmp/judge_probes/<batch_id>` |
| **施工与验收面（轨道 B）** | **`pm-reviewer`**（全景审计） | Antigravity (`gemini-4-hydrogen-xhigh`) | 架构审计与总纲守护：`edit: deny` + **Solo 硬锁（禁派子代理）**；审计冻结区变更、架构腐化度与总纲偏离 | 仅在全景校准停机坪或 L3 `arch` 架构道前置唤醒 |
| **确定性中枢（零 Token）** | **引擎、门禁与沙盒基座** | Python + SQLite | `orchestrator.py` + `flowctl.py` + `gate_l0.py` + `role_launcher.py` + `test_harness.py` + `verify_freeze_list.py` + `anti_mock_audit.py` + `verify_isolation.py` | 事件/状态驱动、Watchdog、租约与进程回收 |

---

## 三、任务三级快慢车道（Routing Tier）

PM 在 `INTAKE` 阶段按影响面打标，由 `gate_l0.py` / `flowctl.py` 硬核验（越级即返回 `TIER_UPGRADE_REQUIRED`）：

| 车道等级 | 适用场景 | 允许跳过环节 | 强制保留底线 |
| :--- | :--- | :--- | :--- |
| **L1 极速道 (`micro`)** | 文案微调、局部样式修整、单点明确 Bug（**零契约变更、零冻结区触碰、修改文件 `≤ 2` 个**） | 跳过契约草稿、`CONTRACT_ACK`、单端指挥可 Solo | L0 物理门禁全绿（冻结区 + 语法/单测/红线审计）+ 老板签收合并 |
| **L2 标准道 (`feature`)** | 常规 Rust Core + Svelte UX 双端功能、新增 IPC/交互四态 | 无（完整五段式流水线，前后端各自重编译） | 契约签核锁哈希 + `file_leases` 互斥锁 + Staging L1 异构盲测 + 成对原子合并 |
| **L3 架构道 (`arch`)** | 触碰 `PROJECT_BINDING.md` 冻结区（`AGENTS.md`、`schemas/graph.schema.json`、`tauri.conf.json` CSP、`VaultStorage` Trait 等）、重构核心 Schema/加密/IPC 协议 | 无（阶段二前置挂载 `pm-reviewer`） | 老板特批令（`boss_freeze_override_token`）+ `pm-reviewer` 前置通过 + L0/L1 全绿 |

---

## 四、五段式对抗编译流水线

1. **阶段一 · 目标锚点与定道（PM → 老板）**：输出 10 行《目标锚点》与四态补全，确认后生成符合 `config/schemas/intent.schema.json` 的 `artifacts/intents/INTENT-xxx.json`，执行 `flowctl.py intake` 入库。
2. **阶段二 · 契约签核与隔离重编译**：
   - L2/L3 签核契约并调用 `flowctl.py contract-ack` 锁定 `contract_hash`；
   - `commander` 与 `ux-lead` 分别提交 `SPEC-xxx-BE.json` / `SPEC-xxx-FE.json`（含 `pre_condition`、`schema_contract`、`four_state_boundaries`、`physical_side_effects`），严禁跨端混写 `write_scope_lock`。
3. **阶段三 · 反向质询与逻辑熔断**：遇到 `BLOCKED_DEPENDENCY` / `BLOCKED_COUPLING` / `QUERY_STATELESS`，附默认兜底调 `flowctl.py query-back`；单任务质询上限 2 次，第 3 次自动转 `ESCALATED`。
4. **阶段四 · 原子切片与互斥抢锁**：通过 `submit-ticket` 与 `acquire-leases` 申请 `file_leases` 排他租约，冲突挂起至 `WAITING_LOCK`。
5. **阶段五 · 双级验收、成对合流与看门狗**：
   - **隔离运行**：`role_launcher.py` 在 `tmp/run_configs/` 生成隔离配置通过 `OPENCODE_CONFIG` / `OPENCODE_CONFIG_CONTENT` 注入，**严禁覆写仓库 `opencode.json`**；
   - **三道看门狗**：Wall Timeout（指挥官 480s / Worker & Judge 600s）、Silence Timeout（180s 无输出强杀 PGID 并自动切换 `fallback_chain` 下一档）、Budget Cap（L1 `1.5` / L2 `6.0` / L3 `12.0` USD）；
   - **L0 Gate**：`gate_l0.py`（冻结区与红线审计 + 车道边界 + `contract_hash` + `cargo test` / `svelte-check` / Python 门禁），打回上限 **3 次**；
   - **Staging & L1 Judge**：双端过 L0 后唤醒 `judge` 输出 `JUDGE-xxx.json`，驳回按 `owner_lane` 打回上限 **2 次**；
   - **成对原子合并与校准停机坪**：`judge` 输出 `PASS` 后老板 `flowctl.py approve --entity BATCH-xxx --action merge` 原子合入、释放租约、刷新 `.agent/02_CODE_MAP.md` 与 `records/CHANGELOG.jsonl`；每累计 3 个 Feature 自动置队列为 `PAUSED` 全景校准。

---

## 五、工作纪律与派发边界

1. **OpenCode 白名单与 Windows UTF-8 铁律**：严禁触发 `ollama-cloud` / `opencode` 禁用通道；Python 门禁与测试统一 `python -X utf8`；严禁读写工作区外路径触发 `external_directory` 阻塞。
2. **派发铁律与防静默**：`subagent_policy = required` 角色跨 `>=3` 文件检索或可拆分切片必须派生对应子代理（禁 `general`）；`subagent_policy = solo` 角色（`judge` / `pm-reviewer`）严禁派生子代理。
3. **短回合脉冲**：PM / 副手单轮最多 3–5 步（派单 / 收路径 / 写 `flow.db`）即结束回合；重型扫描与大段代码修改外派 OpenCode 隔离进程或工作树执行。
4. **Worktree 基线规则**：`git worktree add` 只从已提交 `HEAD` 检出；建 `.worktrees/be-core` / `.worktrees/fe-ux` 前务必保证当前分支已提交，避免拿到旧文件。
