# CLAUDE.md · 跨客户端入口

本工作区（`moneymoney` / Anchor Vault）的唯一入口真源是 [AGENTS.md](AGENTS.md) 与 [state/CURRENT.md](state/CURRENT.md)。
其他客户端（Claude Code / OpenCode / Antigravity / Cursor / Codex 等）只做指向，不复制规则，避免多份真源漂移。

## 开工顺序

1. [AGENTS.md](AGENTS.md) —— 一页宪法、Anchor Vault 不可违背红线与协作车道。
2. [state/CURRENT.md](state/CURRENT.md) —— 当前环境就绪态、断点与下一步。
3. [docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md) —— 当前唯一有效开发切片（Phase 1 / `WO-001`）。
4. [config/PROJECT_BINDING.md](config/PROJECT_BINDING.md) —— 目录所有权隔离与冻结区清单。

## 资产位置

- **技能**：`.agents/skills/`（按角色挂载 SSOT Junction，按角色白名单用 `skill` 工具按需加载，禁止开局全量读取）。
- **便携配置**：`config/portable/` —— 脱敏 OpenCode 角色模板与同步脚本。
- **工程红线与契约**：[docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md)、[contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md)。
- **文档索引**：[docs/README.md](docs/README.md)。

## 铁律摘要

- 严格零外连（`connect-src 'none'`）、无 SQLite、无明文 `localStorage`、单画布顶栏控件 `≤ 5`、无居中弹窗。
- 禁止修改 `docs/specs/**`、`config/PROJECT_BINDING.md` 冻结项及 `.claude/**`；一切状态变更走 `python -X utf8 scripts/flowctl.py`。
