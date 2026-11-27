# CLAUDE.md · 跨客户端入口

本工作区（`moneymoney` / Anchor Vault）的唯一入口真源是 [AGENTS.md](AGENTS.md) 与 [state/CURRENT.md](state/CURRENT.md)。
禁用 Orca，统一由 Antigravity 客户端拉起 `agy` CLI（指挥 `gemini-4-hydrogen-xhigh`）与 `opencode` CLI（UX `oc/muse-spark-1.3-contributor#xhigh` / Worker `oc/deepseek-v4.1-flash#max` / 调研 `oc/hy4-flash-free#high`）。

## 开工顺序

1. [AGENTS.md](AGENTS.md) —— 一页宪法、硬红线与双 CLI 调度定档。
2. [state/CURRENT.md](state/CURRENT.md) —— 当前环境就绪态、断点与下一步。
3. [docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md) —— 当前唯一有效开发切片（Phase 1 / `WO-001`）。
4. [config/PROJECT_BINDING.md](config/PROJECT_BINDING.md) —— 目录所有权隔离与冻结区清单。

## 资产与知识库位置

- **技能**：`.agents/skills/`（35 个 SSOT Junction，`agy` CLI 与 `opencode` CLI 共用发现目录，按需加载）。
- **知识库同步目标**：`D:\Obsidian\程序开发\moneymoney`（执行 `python -X utf8 scripts/sync_to_kb.py` + `kb_sync(lib="程序开发")`）。
- **工程红线与契约**：[docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md)、[contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md)。

## 铁律摘要

- 严格零外连（`connect-src 'none'`）、无 SQLite、无明文 `localStorage`、单画布顶栏控件 `≤ 5`、无居中弹窗。
- 禁止修改 `docs/specs/**`、`config/PROJECT_BINDING.md` 冻结项及 `.claude/**`；一切状态变更走 `python -X utf8 scripts/flowctl.py`。
