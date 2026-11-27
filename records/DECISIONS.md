# DECISIONS · 重大架构与体验分歧决策备忘

> 规则：仅记录经碰撞拍板的重大分歧，开新 Wave 前只读最近 5 条：
> `- [日期/Wave] 决策事项 | 放弃的替代方案及原因 | 已知风险 | 可逆性(高/低)`

- [2026-11-26/Init] 协作总线 Schema 置于 `config/schemas/`，协作引擎自测置于 `scripts/tests/` | 放弃直接占用根目录 `schemas/` 与 `tests/`（因 Anchor Vault `WO-001` 契约锁定 `schemas/graph.schema.json` 及 `tests/**` 归属应用契约与 Judge） | 需在提示中明确总线与业务 Schema 分区 | 高
- [2026-11-26/Init] 单仓一体协作（`flow.db` + `.worktrees/be-core` & `.worktrees/fe-ux`） | 放弃拆成两个独立顶层目录（用户明确要求在 `moneymoney` 单工作区内直接配置开发与协作环境） | worktree 切分依赖先完成 git 基准提交 | 高
