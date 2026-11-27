# Anchor Vault (`mm`) · 开发与多 Agent 协作工作区

本工作区同时承载 **Anchor Vault（mm 软件）** 源码开发与 **V2.1 确定性多 Agent 协作中枢**（禁用 Orca，由 **Antigravity 客户端** 调起 **`agy` CLI** 与 **`opencode` CLI** 协同驱动，知识库同步至 `D:\Obsidian\程序开发\moneymoney`）。

## 快速启动顺序

1. 通读一页宪法 [AGENTS.md](AGENTS.md) 与 [工程红线原文](docs/00-全局开发红线与多Agent协作契约.md)。
2. 核对当前状态 [state/CURRENT.md](state/CURRENT.md)、[.agent/01_ACTIVE_STATE.md](.agent/01_ACTIVE_STATE.md) 与 [docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md)。
3. 阅读本阶段规格 [Phase 1 (V0.1) 开发工单与接口契约](docs/specs/Phase1-V0.1-开发工单与接口契约.md) 与首单契约 [WO-001 数据契约与 Mock 测试套件](contracts/WO-001-数据契约与Mock测试套件.md)。

## 角色与模型定档（Anti + OpenCode 双 CLI）

| 角色 | 调度 CLI | 锁定模型 |
| :--- | :--- | :--- |
| **指挥 (`commander`)** | `agy` CLI | `gemini-4-hydrogen-xhigh` |
| **UX (`ux-lead` / `ux-worker`)** | `opencode` CLI | `oc/muse-spark-1.3-contributor#xhigh` |
| **Worker (`dev-worker`)** | `opencode` CLI | `oc/deepseek-v4.1-flash#max` |
| **调研 (`researcher`)** | `opencode` CLI | `oc/hy4-flash-free#high` |
| **红队终审 (`judge` / `pm-reviewer`)** | `agy` CLI (Solo 只读) | `gemini-4-neon-xhigh` / `gemini-4-hydrogen-xhigh` |

## 原开发文档重命名映射

| 原文件名 | 现归位路径 | 知识库镜像 (`D:\Obsidian\程序开发\moneymoney\`) |
| :--- | :--- | :--- |
| `agents_md_agent.md` | [docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md) | `01-全局开发红线与多Agent协作契约.md` |
| `anchor_vault_v0_1_v1_0.md` | [agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) | `02-产品总纲-V0.1至V1.0.md` |
| `v0_1.md` | [docs/specs/Phase1-V0.1-开发工单与接口契约.md](docs/specs/Phase1-V0.1-开发工单与接口契约.md) | `03-Phase1-V0.1开发工单与接口契约.md` |
| `wo_001_mock.md` | [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) | `04-WO-001-数据契约与Mock测试套件.md` |

## 常用控制命令

```powershell
# 查看状态机与角色预设
python -X utf8 scripts/flowctl.py status
python -X utf8 scripts/role_launcher.py list

# 演练 / 拉起指挥 (agy)、UX (opencode MUSE 1.3)、Worker (opencode DeepSeek 4.1)、调研 (opencode HY4)
python -X utf8 scripts/role_launcher.py launch --role commander --worktree . --spec-file .agent-bus/TASK_TICKET.md --dry-run
python -X utf8 scripts/role_launcher.py launch --role ux-lead --worktree . --spec-file .agent-bus/TASK_TICKET.md --dry-run
python -X utf8 scripts/role_launcher.py launch --role dev-worker --worktree . --spec-file .agent-bus/TASK_TICKET.md --dry-run
python -X utf8 scripts/role_launcher.py launch --role researcher --worktree . --spec-file .agent-bus/TASK_TICKET.md --dry-run

# 同步知识库与运行门禁
python -X utf8 scripts/sync_to_kb.py
python -X utf8 scripts/verify_freeze_list.py
python -X utf8 scripts/verify_isolation.py --project .
python -X utf8 scripts/anti_mock_audit.py --project .
python -X utf8 -m unittest discover -s scripts/tests -v
```
