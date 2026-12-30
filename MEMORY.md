<!-- MEMORY_REDIRECT_20261229 -->
> **历史环境记忆归档提示（2026-12-29 · `RD-20261229-01`）**：本文件正文为 2026-12-01（`v4.4` 五视图时期）历史记录，内含早期模型与旧路径，**严禁作为现行依据**。当前唯一权威入口为 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md)、[SECURITY.md](SECURITY.md) 与 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md`（`v7.7` · `v2.6.0` · `239/239` IPC）。

# MEMORY.md · Anchor Vault (`mm`) 工作区环境记忆

## 一、工作区与分支结构（2026-12-01 更新）
- **定位**：干净产品源码仓（原 V2.1 协作脚本/配置已留档于 `archive/v2.1-collab-hub` 分支）。
- **唯一权威 SSOT**：`D:\Obsidian\程序开发\moneymoney\00_master_outline.md`（v4.4，`CH-01`–`CH-18`）+ `UX预览/{mm4.4..html, 注册区.html, 邮件区.html}`；本地约束见 [AGENTS.md](AGENTS.md) 与 [src/AGENTS.md](src/AGENTS.md)。
- **核心架构裁决（v4.4 + ADR-001）**：
  - **SQLCipher (WAL) 单真源 + 加密冷块**：采用 `rusqlite`（**仅限 `bundled-sqlcipher-vendored-openssl`**，ADR-001 批准例外）+ `SHA-256 + Zstd + XChaCha20-Poly1305` 冷块；废弃早先 `PlainSandboxStorage` / `hot_graph.avh` 双轨方案。
  - **真安全前移**：`vault.envelope`（`Argon2id` 参数持久化 + `HKDF` 包裹随机 `RootKey`）与真锁屏、`zeroize` 清零归入 Phase 1B。
  - **五主视图 + 底部 IDE 控制台**：`总览` / `资产库` / `注册台` / `邮箱中枢` / `关联图谱` + `196px` 可拖拽 IDE 控制台（`指令台` / `本地工具` / `外部协议`）；`staging_proposals`（`待审变更`）为唯一人工审核合库闸门。
  - **受控邮箱网络隔离**：主 crate `src-tauri` 保持 0 泛用 HTTP 依赖；Phase 2A 受控只读 IMAP 与代理能力拆入独立审计 workspace crate `mail-bridge`（强制绑定 `proxy_node_id`，仅 `127.0.0.1` Proton Bridge 免代理）。
- **契约目录**：`schemas/ch02/*.schema.json` 为前后端共同数据契约，`src-tauri/src/core/contract_tests.rs` 校验 Rust DTO、JSON Schema 与 SQL 迁移一致性；`tests/` 留作 Judge 集成验收测试。

## 二、工具链与可用 CLI 模型（2026-12-01 实测）
- **本地工具链已就位**：
  - `rustc 1.100.0`、`cargo 1.100.0`
  - `node v24.19.0`、`pnpm 11.25.0`
  - `python 3.12.7`、`git 2.55.0`
  - `agy.exe`、`opencode v2.0.32`
- **已验证可用模型**：
  - 指挥（Commander）：`agy` CLI · `gemini-4-hydrogen-xhigh`
  - 异构红队（Judge）：`agy` CLI · `claude-sonnet-5-5-high`（只读 `--mode plan`）
  - 工程 Worker（`dev-worker`）：`opencode` CLI · `oc/deepseek-v4.1-flash#max`
  - UX 指挥 / 施工（`ux-worker`）：`opencode` CLI · `oc/muse-spark-1.3-contributor#xhigh`
  - 代码预审（Precheck）：`opencode` CLI · `oc/beam-contributor#max`
  - **已弃用**：`oc/hy4-flash-free`（实测接口返回 HTTP 400，严禁再派）。

## 三、常见踩坑预防
1. **Windows OpenCode CLI 必须闭合 stdin**：派发 `opencode run` 时若不闭合标准输入会无限等待 EOF。正确用法：
   `Get-Content -Raw -Encoding UTF8 '<prompt_file>' | opencode run --standalone --auto --model oc/deepseek-v4.1-flash#max --title "<title>"`
2. **OpenCode 档位参数**：`opencode run` 通过 `--model provider/model#variant` 指定档位（无 `--variant` CLI flag）。
3. **`agy` CLI 参数**：使用原生 slug（如 `gemini-4-hydrogen-xhigh`、`claude-opus-5-5-high`），只读审查显式加 `--mode plan`。
4. **Windows MSVC 与 OpenSSL 构建环境**：若终端未自动找到 `cl.exe` / Windows SDK，可按 [README.md](README.md) 注入 VS 2022 BuildTools `PATH`/`INCLUDE`/`LIB` 或调用 `vcvars64.bat`；另见 `src-tauri/BUILDING.md`（OpenSSL 构建依赖 Strawberry Perl 与纯 ASCII `D:\.cargo-target\anchor-vault` 构建目录）。
5. **敏感文件零入库**：严禁提交 `vault.master`、`vault.kdf-salt`、`*.avh`、`*.db`、`*.db-wal`、`*.db-shm`、`*.envelope`、`.env*` 与 `tmp/visual-check/` 截图杂物。
6. **Skills 挂载**：`.agents/skills/` 为 NTFS Junction 指向共享技能库；如需调整只能用 `cmd /c rmdir`，严禁递归删除。
