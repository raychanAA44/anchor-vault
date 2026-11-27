# KB_INDEX · Anchor Vault (`mm`) 知识库按需检索路由

> 用法：按当前问题扫表定位后，调用 `obsidian-kb` MCP（`kb_search` / `kb_read`）或读取单篇锚点（每次 `≤ 150` 行，最多抽读 2–3 篇），严禁整库盲扫。
> **专项调研默认模型**：`opencode` CLI `oc/hy4-flash-free#high`（`role_launcher.py launch --role researcher`）。

## 一、中心知识库项目真源（`D:\Obsidian\程序开发\moneymoney\`）

| 知识库笔记 | 对应工作区真源 | 说明 |
| :--- | :--- | :--- |
| `D:\Obsidian\程序开发\moneymoney\00-项目总览与知识索引.md` | [README.md](README.md) | 项目入口、目录导航与模型/CLI 架构 |
| `D:\Obsidian\程序开发\moneymoney\01-全局开发红线与多Agent协作契约.md` | [docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md) | 零外连/冷热隔离/UX反膨胀/Judge Gate |
| `D:\Obsidian\程序开发\moneymoney\02-产品总纲-V0.1至V1.0.md` | [agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) | M1–M9 全蓝图与五阶段路线 |
| `D:\Obsidian\程序开发\moneymoney\03-Phase1-V0.1开发工单与接口契约.md` | [docs/specs/Phase1-V0.1-开发工单与接口契约.md](docs/specs/Phase1-V0.1-开发工单与接口契约.md) | V0.1 10 个 IPC 与 `WO-001`~`WO-008` |
| `D:\Obsidian\程序开发\moneymoney\04-WO-001-数据契约与Mock测试套件.md` | [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) | `graph.schema.json` + Mock 夹具规范 |
| `D:\Obsidian\程序开发\moneymoney\05-多Agent协同与环境运行手册.md` | [config/COLLABORATION_RULES.md](config/COLLABORATION_RULES.md) | Anti 客户端 + `agy` + `opencode` 协同手册 |

> 同步命令：`python -X utf8 scripts/sync_to_kb.py`（默认将工作区核心文档同步至 `D:\Obsidian\程序开发\moneymoney`，随后调用 `kb_sync(lib="程序开发")`）。

## 二、Obsidian 跨库锚点

| Vault 名称 | 索引入口 | 适用角色与场景 |
| :--- | :--- | :--- |
| **程序开发** | `D:\Obsidian\程序开发\README.md` | 架构/桌面安全/工程实践（`moneymoney/` 为本项目专库） |
| **设计库** | `D:\Obsidian\设计库\README.md` | `ux-lead` / `ux-worker` / `judge`：UI 工作流、暗黑极简排版 |
| **产品经理** | `D:\Obsidian\产品经理\00-全库索引\00-产品经理-全景地图与导航.md` | `oca-pm` / `judge`：需求消歧、MVP 边界取舍、产品验收 |
| **AI信息库** | `D:\Obsidian\AI信息库\00-AI信息库-全景地图与导航.md` | V0.8+ 本地 MCP Server 与安全桥接 |
