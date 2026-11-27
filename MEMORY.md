# MEMORY.md · Anchor Vault (`mm`) 工作区环境记忆

## 一、环境装配事实（2026-11-26）
- **定位**：单仓一体（Anchor Vault `mm` 源码开发 + V2.1 `flowctl` 确定性多 Agent 协作中枢）。
- **技能挂载**：`.agents/skills/` 采用 NTFS Junction 指向中心 SSOT 真身；摘链只能用 `cmd /c rmdir`，严禁递归删除。
- **门禁区分**：
  - `config/schemas/*.schema.json`：V2.1 协作总线（intent/spec/ticket/judge 等）校验契约；
  - `schemas/graph.schema.json`（`WO-001` 落盘）：Anchor Vault 应用核心图契约。
  - `scripts/tests/`：协作底座与门禁脚本自测；`tests/`：Anchor Vault 应用级集成/Judge 验收测试。
- **工具链现状（2026-11-26 实测）**：
  - 已就位：`python 3.12.7`、`git 2.55.0`、`node v24.19.0`、`pnpm 11.25.0`、`opencode v2.0.32`、`orca.exe`；
  - 未就位：`rustc` / `cargo` 未在系统默认 PATH 及 `C:\`/`D:\`/`E:\` 检测到；执行 `WO-001`~`WO-003` Tauri/Rust 构建前须先安装 Rust（`rustup`）。

## 二、常见踩坑预防
1. **Windows 控制台编码**：所有 Python 脚本显式以 `python -X utf8` 运行，防 `cp950`/`gbk` 编码崩溃。
2. **Worktree 基线**：`git worktree add` 只从已提交 `HEAD` 检出，开工切工作树前先确保主分支干净提交。
3. **OpenCode 技能防重复**：`opencode.json` 已指定 `"skills": [".agents/skills"]`，不要再建 `.claude/skills` 或 `.opencode/skills` 重复挂载。
4. **严禁外连与暗度陈仓**：任何阶段严禁引入 `reqwest`/`fetch`/CDN/`rusqlite`/`localStorage` 存业务数据。
