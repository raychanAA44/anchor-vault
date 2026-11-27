# 模型定档与双 CLI 调用清单（Anti CLI + OpenCode CLI · 禁用 Orca）

> 适用范围：Antigravity 客户端主控、所有 `agy` CLI 与 `opencode` CLI 执行会话。

---

## 一、强制模型与 CLI 分工铁律

| 角色 | 唯一调度 CLI | 锁定模型与档位 | 职责边界 |
|---|---|---|---|
| **指挥 (`commander`)** | **`agy` CLI** | **`gemini-4-hydrogen-xhigh`** | 技术路线重制、架构契约签核、`schemas/` 与 `src-tauri/` 总控拆片 |
| **UX 指挥与界面 (`ux-lead` / `ux-worker`)** | **`opencode` CLI** | **`oc/muse-spark-1.3-contributor#xhigh`** | Svelte 5 单画布反膨胀、虚拟滚动矩阵、抽屉链式瞬移与视觉切片 |
| **工程施工 Worker (`dev-worker`)** | **`opencode` CLI** | **`oc/deepseek-v4.1-flash#max`** | Rust Core、Tauri IPC、解析器、测试切片施工 |
| **调研 (`researcher` / `scrum-researcher`)** | **`opencode` CLI** | **`oc/hy4-flash-free#high`** | **仅限调研**（KB/竞品/依赖边界取证；**严禁用于指挥或写业务源码**） |
| **文档同步 (`doc-worker`)** | **`opencode` CLI** | **`oc/hy4-flash-free#high`** | 文档整理与 `D:\Obsidian\程序开发\moneymoney` 同步（禁改源码与测试） |
| **只读预审 (`precheck` / `quick-review`)** | **`opencode` CLI** | **`oc/beam-free#max`** | 合并前只读 Diff 预审、外连与反造假初筛 |
| **独立红队终审 (`judge`)** | **`agy` CLI** (Solo) | **`gemini-4-neon-xhigh`** (备 `youzi/gpt-6.2-sol#max`) | 两段碰撞 + Anchor Vault Judge Gate 终审（只读 `--mode plan`，禁子代理） |
| **全景架构审计 (`pm-reviewer`)** | **`agy` CLI** (Solo) | **`gemini-4-hydrogen-xhigh`** | L3 `arch` 冻结区前置审查 & 阶段校准审计（只读 `--mode plan`，禁子代理） |

> 兜底链原则：仅当主力模型上游限流/故障时，由 `scripts/role_launcher.py` 按 `config/role_presets.json` 自动切入同级别兜底（`oc/hungerg-free#max` / `oc/beam-free#max`），**严禁把 `oc/hy4-flash-free` 放到指挥或工程 Worker 链**。

---

## 二、标准调用命令（由 Anti 客户端直接拉起）

```powershell
# 1. 指挥（Hydrogen XHigh · agy CLI）
python -X utf8 scripts/role_launcher.py launch --role commander --worktree . --spec-file .agent-bus/TASK_TICKET.md

# 2. UX 指挥 / 界面施工（MUSE Spark 1.3 · opencode CLI）
python -X utf8 scripts/role_launcher.py launch --role ux-lead --worktree . --spec-file artifacts/specs/ux_slice.md
python -X utf8 scripts/role_launcher.py launch --role ux-worker --worktree .worktrees/fe-ux --spec-file artifacts/tickets/ux_01.md

# 3. 工程 Worker（DeepSeek 4.1 Flash MAX · opencode CLI）
python -X utf8 scripts/role_launcher.py launch --role dev-worker --worktree .worktrees/be-core --spec-file artifacts/tickets/be_01.md

# 4. 专项调研（HY4 Flash Free · opencode CLI）
python -X utf8 scripts/role_launcher.py launch --role researcher --worktree . --spec-file requests/research_topic.md

# 5. 独立 Judge / 架构审计（agy CLI 只读 plan 模式）
python -X utf8 scripts/role_launcher.py launch --role judge --worktree . --spec-file reviews/judge_brief.md
```

直接 CLI 原生形式（等价）：
- `agy -p --model gemini-4-hydrogen-xhigh --mode accept-edits --output-format json --add-dir D:/租界/一号大楼/idea/moneymoney`
- `opencode run --format json --agent ux-lead --model oc/muse-spark-1.3-contributor#xhigh --file <spec.md>`
- `opencode run --format json --agent dev-worker --model oc/deepseek-v4.1-flash#max --file <spec.md>`
- `opencode run --format json --agent researcher --model oc/hy4-flash-free#high --file <spec.md>`
