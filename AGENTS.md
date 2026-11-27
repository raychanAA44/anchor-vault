# Anchor Vault (mm) · 开发与多 Agent 协作总控宪法（V2.1 · Anti+OpenCode 版）

> 本文件为 `moneymoney`（Anchor Vault / mm 软件）唯一常驻一页入口宪法。所有研发与协作状态经 `python -X utf8 scripts/flowctl.py` 写入 `flow.db`；跨角色交接物使用 `config/schemas/*.schema.json` 强校验 JSON；工程硬红线细则见 [全局开发红线与多 Agent 协作契约](docs/00-全局开发红线与多Agent协作契约.md)。
> **调度载体（禁用 Orca）**：由 **Antigravity 客户端** 通过 **`agy` CLI** 与 **`opencode` CLI**（及 `scripts/role_launcher.py`）直驱调度各角色；知识库真源同步至 `D:\Obsidian\程序开发\moneymoney`。

---

## 一、核心硬律（一票否决）

1. **Anchor Vault 不可违背产品红线**：
   - **严格零外连**：`tauri.conf.json` CSP 写死 `connect-src 'none'`；Rust 后端禁 `reqwest`/`ureq`/`surf`/`hyper` client 等外连依赖；前端禁 `fetch`/`XMLHttpRequest`/`WebSocket`/CDN；零在线测活与云同步。
   - **纯内存热图谱 + 冷热物理隔离**：严禁 SQLite（`rusqlite`/`sqlx`/`tauri-plugin-sql`）；热图谱用 `MessagePack + Zstd`（Argon2id + XChaCha20-Poly1305），敏感结构体实现 `zeroize::ZeroizeOnDrop`；Rust 扫描器禁读浏览器加密 `Cookies` 库，禁调用 DPAPI/Keychain 解密第三方浏览器凭据。
   - **AI 零信任写入闸**：外部 Agent / 解析器 / 哨兵禁直写主库，所有变更须经 `Staging Inbox` 人类审核 Diff 后合库；`storageState.json` 严禁进入云端 LLM 上下文。
   - **单画布 UX 反膨胀铁律**：Zero-Sidebar（禁侧栏/底栏/多路由/Dashboard）；主画布静默顶栏控件严格 `≤ 5`；空白即隐藏；禁居中 Modal 弹窗，所有详情与链式瞬移在右侧 `InspectorDrawer` 内完成。
   - **锁死技术栈**：Tauri 2.0 + Rust / Svelte 5 (Runes) + TypeScript strict / Tailwind CSS v4 + Bits UI / TanStack Table + Sigma.js；严禁 Electron/Python 后端/React/Vue/前端路由/传统后台 UI 库。
2. **默认即生产 + 阶段边界铁律**：
   - 状态只认 `LIVE`（真实构建与链路跑通）与 `PARTIAL / BLOCKED`；禁 `enabled:False`，**严禁 `PASS` 与 `NOT_TESTED` 并存**。
   - 严守当前阶段边界（见 [Phase 1 开发工单](docs/specs/Phase1-V0.1-开发工单与接口契约.md)）：V0.1 严禁偷做 V0.2+ 能力（WebGL 星图、Argon2 隐写壳、MCP Server、本地扫描器、HTML 胶囊）。
3. **三级快慢车道与物理门禁**：
   - `micro`（`≤ 2` 文件、零契约变更、零冻结区触碰）：跳过 `CONTRACT_ACK` 与切片，必过 L0 门禁 + 老板签收；
   - `feature`（标准双端）：`CONTRACT_ACK` → 隔离重编译 → 互斥租约（`file_leases`）→ L0 → `STAGING_INTEGRATION` 异构 `judge` → 成对合并；
   - `arch`（触碰 [项目绑定](config/PROJECT_BINDING.md) 冻结区、核心 Schema 或 IPC 契约）：必带老板特批令 + `pm-reviewer` 前置审计。
4. **红蓝分离、模型定档与硬熔断上限**：
   - **定档（禁跨角色降智）**：技术/架构指挥（`commander`）= **`agy` `gemini-4-hydrogen-xhigh`**；UX 指挥与前端施工（`ux-lead` / `ux-worker`）= **`opencode` `oc/muse-spark-1.3-contributor#xhigh`**；开发施工 Worker（`dev-worker` / 通用切片）= **`opencode` `oc/deepseek-v4.1-flash#max`**；专项调研（`researcher`）= **`opencode` `oc/hy4-flash-free#high`**（严禁 `hy4` 用于指挥或工程施工）；验收红队（`judge` / `pm-reviewer`）= `agy` Solo 只读异构复核（`edit: deny`，禁派子代理）。
   - **熔断上限**：反向质询 `≤ 2` 次、L0 门禁 `≤ 3` 次、Judge 驳回 `≤ 2` 次、同因连续修补 `≤ 2` 次；超限立即冻结转 `ESCALATED` 交老板裁决。
5. **总纲冻结与知识库双轨同步**：
   - [产品总纲 V0.1→V1.0](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) 冻结不整篇重写；重要决策写入 `records/DECISIONS.md`，阶段文档通过 `scripts/sync_to_kb.py` 同步至 `D:\Obsidian\程序开发\moneymoney`。

---

## 二、SSOT 真源与开工顺序

1. **实时状态盘**：[.agent/01_ACTIVE_STATE.md](.agent/01_ACTIVE_STATE.md)（投影自 `flow.db`）+ [.agent/02_CODE_MAP.md](.agent/02_CODE_MAP.md) + [当前断点](state/CURRENT.md) + [当前切片](docs/specs/CURRENT_SLICE.md)。
2. **规则与基线**：[协作规则](config/COLLABORATION_RULES.md)、[项目绑定与冻结清单](config/PROJECT_BINDING.md)、[Wave 轻协议](config/WAVE_PROTOCOL.md)、[每日模型清单](config/DAILY_MODEL_PLAYBOOK.md)。
3. **确定性中枢入口**：`python -X utf8 scripts/flowctl.py` / `scripts/role_launcher.py`（`agy` + `opencode` 派发器）/ `scripts/gate_l0.py` / `scripts/orchestrator.py` / `scripts/sync_to_kb.py` / `scripts/verify_freeze_list.py` / `scripts/anti_mock_audit.py` / `scripts/verify_isolation.py`。
4. **首单开工入口**：Phase 1 首单 `WO-001` 数据契约源在 [WO-001 数据契约与 Mock 测试套件](contracts/WO-001-数据契约与Mock测试套件.md)，由 Antigravity 客户端拉起 `commander`（`agy` `gemini-4-hydrogen-xhigh`）与 `ux-lead`（`opencode` `oc/muse-spark-1.3-contributor#xhigh`）按契约并行开工。
