# 每日模型调用与免费额度清零清单（Anchor Vault 工作区基线）

> 适用范围：人类、`commander`、`ux-lead`、`dev-worker`、`ux-worker`、`doc-worker`、`hungerg-worker`、`precheck`、`judge`、`pm-reviewer`、`researcher`。

---

## 一、四条硬约束

1. **OpenCode 只用白名单通道**：继承全局 `~/.config/opencode/opencode.json` 白名单（`enabled_providers: ["oc", "youzi", "auto", ...]`，`disabled_providers: ["opencode", "ollama", "ollama-cloud"]`），严禁触发禁用通道。
2. **Free 模型开足推理档位**：
   - `oc/beam-free`：`--variant max`（只读预审、全仓探索、轻量脚本，禁用于复杂架构拍板）
   - `oc/hy4-flash-free`：`--variant high`（**仅限文档整理、KB 采集与调研报告，严禁用于任何指挥或工程施工/核验**）
   - `oc/hungerg-free`：`--variant max`（通用工程/测试并行切片 Free Worker，1M 上下文/65.5K 输出）
   - Cline 原生 Free：`baidu/ernie-5.5-flash-preview:free --thinking xhigh`（纯文档整理/采集优先消耗）
3. **每日免费额度优先烧完再切主力计费档**：各 Free 池独立并发上限 **4**，禁止全堆单池。
4. **模型掉档防护**：统一通过 `python -X utf8 scripts/role_launcher.py` 准备隔离配置或派发，防止动态会话无显式 model 时掉档。

---

## 二、角色模型定档速查表

| 角色 | 运行载体 | Tier 0 主力 | Tier 1 / 兜底链 | 适用工作 |
|---|---|---|---|---|
| **PM (`oca-pm`)** | Antigravity | `gemini-4-neon` | — | 意图拆解、目标锚点、`flowctl intake`、产品验收 |
| **Scrum / `researcher`** | OpenCode / Antigravity | `oc/hy4-flash-free` (`high`) | `gemini-3.8-flash` → `oc/deepseek-v4.1-flash` | KB/竞品调研、契约草稿（零写业务源码） |
| **`commander`** (Rust/Architect) | OpenCode | `oc/deepseek-v4.1-flash` (`max`) | `oc/hungerg-free` → `oc/beam-free`（禁 `hy4`） | 契约签核、`schemas/`、`src-tauri/` 架构与拆片 |
| **`ux-lead`** (Svelte 5 UX) | OpenCode | `oc/muse-spark-1.3-contributor` (`xhigh`) | `oc/deepseek-v4.1-flash` → `oc/hungerg-free` → `oc/beam-free` | 单画布 UI、矩阵、抽屉瞬移架构与拆片 |
| **`dev-worker`** | OpenCode | `oc/deepseek-v4.1-flash` (`max`) | `oc/hungerg-free` → `oc/beam-free` | Rust Core / Tauri IPC / Bridge 切片施工 |
| **`ux-worker`** | OpenCode | `oc/muse-spark-1.3-contributor` (`xhigh`) | `oc/hungerg-free` → `oc/beam-free` → `oc/deepseek-v4.1-flash` | Svelte 5 / Tailwind v4 / Bits UI / 交互排版切片 |
| **`hungerg-worker`** | OpenCode | `oc/hungerg-free` (`max`) | `oc/beam-free` → `oc/deepseek-v4.1-flash` | 通用并发工程/测试切片（Free 池） |
| **`precheck` / `quick-review`** | OpenCode | `oc/beam-free` (`max`) | `oc/hungerg-free` → `oc/deepseek-v4.1-flash` | 合并前只读 Diff 预审、外连/反造假扫描 |
| **`doc-worker` / `doc-collect`** | OpenCode / Cline | `baidu/ernie-5.5-flash-preview:free` (`xhigh`) / `oc/hy4-flash-free` | `gemini-3.8-flash` → `oc/deepseek-v4.1-flash` | README / 台账 / 知识库文档同步（禁改源码） |
| **`judge`** (红队验收) | Antigravity / OpenCode | `gemini-4-neon` (Solo) | `youzi/gpt-6.2-sol` (`max`, Solo) | 两段碰撞 + Judge Gate 验收（`edit: deny`） |
| **`pm-reviewer`** (架构审计) | Antigravity / OpenCode | `gemini-4-hydrogen-xhigh` (Solo) | `oc/deepseek-v4.1-flash` (`max`) | L3 `arch` 冻结区前置审查 & 全景校准 |

## 三、常用演练与启动命令

```powershell
# 查看全部角色与模型链
python -X utf8 scripts/role_launcher.py list

# 为指定工作树准备隔离配置（不污染仓库 opencode.json）
python -X utf8 scripts/role_launcher.py prepare --role commander --worktree . --task-id WO-001

# 干跑查看完整 Watchdog 注入指令
python -X utf8 scripts/role_launcher.py launch --role commander --worktree . --spec-file .agent-bus/TASK_TICKET.md --dry-run
```
