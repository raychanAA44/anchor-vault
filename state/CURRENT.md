# 当前状态

- 更新时间：2026-11-26
- 项目：**Anchor Vault (`mm`)** — 纯离线数字身份拓扑与运行时凭据中枢
- 阶段：**环境装配完成，等待 Antigravity 客户端拉起 `agy` / `opencode` 启动 Phase 1 (V0.1) · `WO-001`**
- 活跃切片：[docs/specs/CURRENT_SLICE.md](docs/specs/CURRENT_SLICE.md)

## 调度载体与模型定档（禁用 Orca）
- **调度链路**：Antigravity 客户端调起 **`agy` CLI** 与 **`opencode` CLI**（经 `scripts/role_launcher.py`）
- **指挥 (`commander`)**：`agy` CLI · `gemini-4-hydrogen-xhigh`
- **UX (`ux-lead` / `ux-worker`)**：`opencode` CLI · `oc/muse-spark-1.3-contributor#xhigh`
- **Worker (`dev-worker`)**：`opencode` CLI · `oc/deepseek-v4.1-flash#max`
- **调研 (`researcher`)**：`opencode` CLI · `oc/hy4-flash-free#high`
- **知识库同步目标**：`D:\Obsidian\程序开发\moneymoney`（`scripts/sync_to_kb.py` + `kb_sync`）

## 主机工具链实测快照
- 已就位：`python 3.12.7`、`git 2.55.0`、`node v24.19.0`、`pnpm 11.25.0`、`agy.exe`、`opencode v2.0.32`
- **待补宿主工具链提醒**：`rustc` / `cargo` 未在当前系统默认 PATH 及 `C:\`/`D:\`/`E:\` 检测到——正式启动 `WO-001` 构建 Tauri 2.0 / Rust 内核前需安装 Rust 工具链（`rustup`）。

## 下一步（给入驻开发 Agents）
1. 由 Antigravity 客户端启动 `commander`（`agy` `gemini-4-hydrogen-xhigh`）接领 `WO-001`；
2. 依据 [contracts/WO-001-数据契约与Mock测试套件.md](contracts/WO-001-数据契约与Mock测试套件.md) 初始化 `anchor-vault` Tauri 2.0 + Svelte 5 骨架、配置 `tauri.conf.json` CSP (`connect-src 'none'`) 并落盘 `schemas/graph.schema.json` 与 `schemas/fixtures/`；
3. 契约校验通过后，并行驱动 `dev-worker` (`oc/deepseek-v4.1-flash#max`) 与 `ux-lead`/`ux-worker` (`oc/muse-spark-1.3-contributor#xhigh`) 推进 `WO-002`~`WO-007`。
