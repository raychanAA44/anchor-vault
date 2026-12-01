# CLAUDE.md · 跨客户端入口

本工作区（`moneymoney` / Anchor Vault）的唯一工程与产品入口真源为：
1. [AGENTS.md](AGENTS.md) —— 仓库级开发宪法（含 **ADR-001 `rusqlite` `bundled-sqlcipher-vendored-openssl` 例外**、零外连、AI 零信任写入闸、v4.4 五主视图 + 底部 IDE 控制台与 Judge Gate）。
2. [src/AGENTS.md](src/AGENTS.md) —— 前端 UX 与视觉铁律（v4.4 定高 `44/40/32/28px`、0px 抖动、0 Emoji、0 容器渐变、双主题 WCAG AA）。
3. `D:\Obsidian\程序开发\moneymoney\00_master_outline.md` —— **v4.4 唯一权威产品/交互/系统架构规格真源（SSOT，`CH-01`–`CH-18`）**。

> 原 V2.1 协作底座脚本与旧版文档已完整归档在 `archive/v2.1-collab-hub` 分支供追溯，主分支 `master` 只保留干净产品源码、Schema 契约与核心文档。

## 模型角色分工与 CLI 规范

- **PM 总控**：Antigravity 主会话，负责目标锚点、碰撞仲裁与阶段验收建议；不直接写业务代码。
- **技术指挥（Commander）**：`agy` CLI · `gemini-4-hydrogen-xhigh`，负责方案碰撞、IPC/Schema 契约冻结、写域隔离拆单与合并验收。
- **UX 指挥 / 施工**：`opencode` CLI · `oc/muse-spark-1.3-contributor#xhigh`，守护 `UX预览/` 三份骨架与双主题 WCAG AA 施工。
- **工程 Worker**：`opencode` CLI · `oc/deepseek-v4.1-flash#max`，执行 Rust / SQLCipher / IPC / 密码学 / 单测白名单切片（Windows 下务必通过管道闭合 stdin：`Get-Content -Raw -Encoding UTF8 '<prompt>' | opencode run --standalone --auto ...`）。
- **代码预审（Precheck）**：`opencode` CLI · `oc/beam-free#max`，合并前静态红线、反 Mock、零外连、白名单初筛（已弃用返回 400 的 `oc/hy4-flash-free`）。
- **异构红队（Judge）**：`agy` CLI · `claude-opus-5-5-high`（`--mode plan` 只读），负责每阶段关口跨家族审查与一票否决门。

## 铁律摘要

- **默认零外连 + 单真源加密落盘**：主 crate `src-tauri/Cargo.toml` 禁泛用 HTTP 客户端；SQLCipher (WAL) 唯一允许 `rusqlite`（仅限 `bundled-sqlcipher-vendored-openssl`，ADR-001）+ SHA-256 加密冷块；Phase 2A 受控邮箱网络仅限独立审计 workspace crate `mail-bridge`；前端 `src/**` 永远严禁 `fetch` / `XMLHttpRequest` / `WebSocket` / 明文 `localStorage`。
- **v4.4 五主视图 + 底部 IDE 控制台**：`总览` / `资产库` / `注册台` / `邮箱中枢` / `关联图谱` + `196px` 可拖拽 IDE 控制台；`待审变更` 为外部/自动写入唯一闸门；`0` Unicode Emoji、`0` 容器渐变、`0` 假数据冒充落盘。
