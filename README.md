# Anchor Vault (`mm`) · 开发与多 Agent 协作工作区

本工作区同时承载 **Anchor Vault（mm 软件）** 源码开发与 **V2.1 确定性多 Agent 协作中枢**（参照 `PMOffice` 架构，单仓内闭环，配合 git worktree 隔离并行施工）。

## 快速启动顺序

1. 通读一页宪法 [AGENTS.md](AGENTS.md) 与 [工程红线原文](docs/00-全局开发红线与多Agent协作契约.md)。
2. 核对当前状态 [state/CURRENT.md](state/CURRENT.md)、[.agent/01_ACTIVE_STATE.md](.agent/01_ACTIVE_STATE.md) 与 [docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md)。
3. 阅读本阶段规格 [Phase 1 (V0.1) 开发工单与接口契约](docs/specs/Phase1-V0.1-开发工单与接口契约.md) 与首单契约 [WO-001 数据契约与 Mock 测试套件](contracts/WO-001-数据契约与Mock测试套件.md)。

## 原开发文档重命名映射

| 原文件名 | 现归位路径 | 定位说明 |
| :--- | :--- | :--- |
| `agents_md_agent.md` | [docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md) | 工程开发硬红线、单画布反膨胀铁律、锁死技术栈与 Judge 门禁 |
| `anchor_vault_v0_1_v1_0.md` | [agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) | 冻结产品总纲：M1–M9 蓝图、数据/MCP 契约与 V0.1→V1.0 路线 |
| `v0_1.md` | [docs/specs/Phase1-V0.1-开发工单与接口契约.md](docs/specs/Phase1-V0.1-开发工单与接口契约.md) | Phase 1 (V0.1) 冻结 IPC 契约、DAG 拓扑与 `WO-001`~`WO-008` 工单 |
| `wo_001_mock.md` | [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) | `WO-001` 唯一数据契约真源（Schema + V0.1 Mock + 导入样例） |

## 工作区目录结构

```text
moneymoney/
├─ AGENTS.md                    一页总控宪法（入口真源）
├─ CLAUDE.md                    跨客户端入口指针
├─ README.md                    本导航页
├─ opencode.json                工作区 OpenCode 角色与技能白名单配置
├─ flowctl.cmd                  flowctl 状态机快捷入口
├─ flow.db                      V2.1 SQLite WAL 状态真源（git 忽略，脚本维护）
├─ agentsplan/                  冻结产品总纲（V0.1 → V1.0）
├─ contracts/                   契约文档与 JSON 契约真源
├─ docs/                        现行工程红线、知识库指引与索引
│  └─ specs/                    当前活跃阶段工单与 CURRENT_SLICE.md
├─ config/                      协作规则、角色预设、绑定/冻结清单、总线 Schema、便携模板
├─ state/                       CURRENT.md、CAPABILITIES.md、KB_INDEX.md
├─ .agent/                      00_CONTEXT_INIT / 01_ACTIVE_STATE / 02_CODE_MAP
├─ .agents/skills/              按角色筛选挂载的 SSOT Junction 技能集
├─ .claude/                     权限硬拒绝与 SessionStart 黑板注入钩子
├─ .agent-bus/                  轻量本地工单与交接槽位
├─ scripts/                     flowctl / role_launcher / gate_l0 / orchestrator / 门禁脚本
├─ artifacts/                   intents / specs / tickets / inbox / queries（JSON 交接产物）
├─ reviews/                     Judge 验收报告与前置审计记录
├─ rfcs/                        调研短板与反骨架提案
├─ planning/ · requests/        阶段规划与专项需求
├─ tickets/                     工单记录归档
├─ records/                     DECISIONS.md / CHANGELOG.jsonl / ai-errors/
└─ tmp/                         隔离运行配置与 judge_probes（git 忽略）
```

> 待 `WO-001` 启动后，应用源码将按契约落入 `schemas/`、`src-tauri/`、`src/`、`tests/`、`packages/`。

## 常用控制命令

```powershell
# 查看状态机与角色预设
python -X utf8 scripts/flowctl.py status
python -X utf8 scripts/role_launcher.py list

# 准备隔离角色配置 / 演练派发
python -X utf8 scripts/role_launcher.py prepare --role commander --worktree .
python -X utf8 scripts/role_launcher.py launch --role commander --worktree . --spec-file artifacts/specs/demo.md --dry-run

# 运行环境与代码门禁
python -X utf8 scripts/verify_freeze_list.py
python -X utf8 scripts/verify_isolation.py --project .
python -X utf8 scripts/anti_mock_audit.py --project .
python -X utf8 -m unittest discover -s scripts/tests -v
```
