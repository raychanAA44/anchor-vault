# MEMORY.md · Anchor Vault (`mm`) 工作区环境记忆

## 一、环境装配事实（2026-11-26）
- **定位**：单仓一体（Anchor Vault `mm` 源码开发 + V2.1 `flowctl` 确定性多 Agent 协作中枢）。
- **调度链路（禁用 Orca）**：Antigravity 客户端调起 **`agy` CLI** 与 **`opencode` CLI**（经 `scripts/role_launcher.py`）。
  - 指挥 (`commander`)：`agy` CLI · `gemini-4-hydrogen-xhigh`
  - UX (`ux-lead` / `ux-worker`)：`opencode` CLI · `oc/muse-spark-1.3-contributor#xhigh`
  - 工程 Worker (`dev-worker`)：`opencode` CLI · `oc/deepseek-v4.1-flash#max`
  - 调研 (`researcher`)：`opencode` CLI · `oc/hy4-flash-free#high`
- **知识库同步目标**：`D:\Obsidian\程序开发\moneymoney`（脚本 `scripts/sync_to_kb.py`，同步后触发 `obsidian-kb` `kb_sync(lib="程序开发")`）。
- **技能挂载**：`.agents/skills/` 采用 NTFS Junction 指向中心 SSOT 真身（`agy` CLI 与 `opencode` CLI 共同识别）；摘链只能用 `cmd /c rmdir`，严禁递归删除。
- **门禁区分**：
  - `config/schemas/*.schema.json`：V2.1 协作总线校验契约；
  - `schemas/graph.schema.json`（`WO-001` 落盘）：Anchor Vault 应用核心图契约。
  - `scripts/tests/`：协作底座与门禁脚本自测；`tests/`：Anchor Vault 应用级集成/Judge 验收测试。
- **工具链现状（2026-11-26 实测）**：
  - 已就位：`python 3.12.7`、`git 2.55.0`、`node v24.19.0`、`pnpm 11.25.0`、`agy.exe`、`opencode v2.0.32`；
  - 未就位：`rustc` / `cargo` 未在系统默认 PATH 及 `C:\`/`D:\`/`E:\` 检测到；执行 `WO-001`~`WO-003` Tauri/Rust 构建前须先安装 Rust（`rustup`）。

## 二、常见踩坑预防
1. **OpenCode CLI 档位参数**：`opencode run` 通过 `--model provider/model#variant` 指定推理档位（无 `--variant` CLI flag）。
2. **`agy` CLI 模型名**：使用 `agy models` 原生 slug（如 `gemini-4-hydrogen-xhigh`、`gemini-4-neon-xhigh`），只读审查显式加 `--mode plan`。
3. **Windows 控制台编码**：所有 Python 脚本显式以 `python -X utf8` 运行，防编码崩溃。
4. **Worktree 基线**：`git worktree add` 只从已提交 `HEAD` 检出，切工作树前先确保主分支干净提交。
5. **严禁外连与暗度陈仓**：任何阶段严禁引入 `reqwest`/`fetch`/CDN/`rusqlite`/`localStorage` 存业务数据。
