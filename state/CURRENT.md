# 当前状态

- 更新时间：2026-11-26
- 项目：**Anchor Vault (`mm`)** — 纯离线数字身份拓扑与运行时凭据中枢
- 阶段：**环境装配完成，等待 PM / Architect (`commander`) 启动 Phase 1 (V0.1) · `WO-001`**
- 代码基线：初始基准提交（环境与协作中枢就绪，业务源码尚未开始）
- 活跃切片：[docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md)

## 环境核验快照
- 确定性中枢：`scripts/flowctl.py`、`scripts/role_launcher.py`、`scripts/gate_l0.py`、`scripts/orchestrator.py`、`scripts/verify_freeze_list.py`、`scripts/anti_mock_audit.py`、`scripts/verify_isolation.py`
- 主机工具链实测就位：`python 3.12.7`、`git 2.55.0`、`node v24.19.0`、`pnpm 11.25.0`、`opencode v2.0.32`、`orca.exe`
- **待补宿主工具链提醒**：`rustc` / `cargo` 未在当前系统默认 PATH 及 `C:\`/`D:\`/`E:\` 检测到——正式启动 `WO-001` 构建 Tauri 2.0 / Rust 内核前需安装 Rust 工具链（`rustup`）。

## 下一步（给入驻开发 Agents）
1. PM / 老板确认启动 Phase 1 (`V0.1`)，或由 `commander`（Architect）接领 `WO-001`；
2. 依据 [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) 初始化 `anchor-vault` Tauri 2.0 + Svelte 5 骨架、配置 `tauri.conf.json` CSP (`connect-src 'none'`) 并落盘 `schemas/graph.schema.json` 与 `schemas/fixtures/`；
3. 契约落盘校验通过后，并行推进 Rust Core (`WO-002`/`WO-003`) 与 Svelte UX (`WO-004`~`WO-007`)。

## 硬约束（不变）
- 零外连（`connect-src 'none'`）、无 SQLite、热内存图谱 + `MessagePack + Zstd`、AI `Staging Inbox` 零信任写入闸；
- 单画布反膨胀：Zero-Sidebar、静默顶栏 `≤ 5` 控件、空白即隐藏、抽屉链式瞬移（无居中 Modal）；
- 所有状态变更经 `python -X utf8 scripts/flowctl.py`，严禁手改 `flow.db`。
