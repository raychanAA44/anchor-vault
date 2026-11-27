# KB_INDEX · Anchor Vault (`mm`) 知识库按需检索路由

> 用法：按当前问题扫表定位后，调用 `obsidian-kb` MCP（`kb_search` / `kb_read`）或读取单篇锚点（每次 `≤ 150` 行，最多抽读 2–3 篇），严禁整库盲扫。

## 一、本工作区核心真源索引

| 路径 | 定位 | 何时读取 |
| :--- | :--- | :--- |
| [AGENTS.md](AGENTS.md) | 一页开发与协作总控宪法 | 每轮会话开工第 1 步 |
| [docs/00-全局开发红线与多Agent协作契约.md](docs/00-全局开发红线与多Agent协作契约.md) | 零外连/冷热隔离/UX反膨胀/Judge Gate 硬规范 | 设计、编写或审查任何代码前 |
| [agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) | M1–M9 全景蓝图与五阶段交付路线 | 规划切片、核对架构或防止范围越界 |
| [docs/specs/Phase1-V0.1-开发工单与接口契约.md](docs/specs/Phase1-V0.1-开发工单与接口契约.md) | V0.1 冻结 10 个 IPC Commands 与 `WO-001`~`WO-008` | 拆解或执行 Phase 1 切片 |
| [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) | `graph.schema.json` + V0.1 Mock + 导入样例 | 执行 `WO-001`~`WO-008` 对齐数据模型 |
| [config/PROJECT_BINDING.md](config/PROJECT_BINDING.md) | 目录所有权隔离与冻结清单 | 拆单、加锁或修改核心文件前 |

## 二、Obsidian 外部知识库路由（通过 `obsidian-kb` 按需调用）

| Vault 名称 | 索引入口 | 适用角色与场景 |
| :--- | :--- | :--- |
| **程序开发** | `D:\Obsidian\程序开发\README.md` | `commander` / `dev-worker` / `researcher`：桌面客户端架构、安全与工程实践 |
| **设计库** | `D:\Obsidian\设计库\README.md` | `ux-lead` / `ux-worker` / `judge`：UI 工作流、暗黑极简克制设计、排版方法 |
| **产品经理** | `D:\Obsidian\产品经理\00-全库索引\00-产品经理-全景地图与导航.md` | `oca-pm` / `judge`：需求消歧、MVP 边界取舍、产品验收基准 |
| **AI信息库** | `D:\Obsidian\AI信息库\00-AI信息库-全景地图与导航.md` | 阶段 V0.8+ 本地 MCP Server 与安全网关桥接设计 |
