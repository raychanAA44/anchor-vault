<!-- ARCHIVE_NOTICE_20261229 -->
> **已归档历史交接记录（非现行 · 2026-12-29）**：本文件为早期 `v0.5` 阶段留档，内含已退役旧路由与视觉草稿，**严禁作为现行开发依据**。现行权威入口见 [AGENTS.md](../AGENTS.md)、[src/AGENTS.md](../src/AGENTS.md) 与 [docs/impl_contracts/](impl_contracts/)。

# Anchor Vault (`mm`) · V0.5（Phase 3 收官）交接文档

> **交接日期**：2026-12-07  
> **状态**：`V0.5_COMPLETE` · **`human_signoff: PENDING`**（待人类试用/签收后启动 Phase 4 / V1.0）  
> **工作区**：`D:\租界\一号大楼\idea\moneymoney`（分支 `master`，HEAD `d87c7b4`，0 残留 worktree）  
> **唯一产品/架构 SSOT**：`D:\Obsidian\程序开发\moneymoney\00_master_outline.md`（v4.4，`CH-01`–`CH-18`）与仓库根目录 [AGENTS.md](file:///D:/租界/一号大楼/idea/moneymoney/AGENTS.md)

---

## 一、已验证基线（VERIFIED @ `d87c7b4`）

| 核验项 | 实测结果 |
| :--- | :--- |
| Git 基线 | `master` `d87c7b4`（`fix(p3b): close oc-sol6.2 blocking deltas B1-B3`），`schema_version = 6`，`PY_COUNT = 0`，`SECRET_OR_DB_COUNT = 0` |
| Rust 编译 | `cargo check --manifest-path src-tauri/Cargo.toml --tests` 与 `--release` 均 **0 errors / 0 warnings** |
| Rust / Sidecar 单测 | `crates/mail-bridge` **46 passed / 0 failed**；`anchor-vault --lib` **391 passed / 0 failed / 1 ignored**（`core::graph` 墙钟基准）；合计 **437 passed** |
| 前端检查与打包 | `pnpm exec svelte-check --tsconfig ./tsconfig.json` `0 errors / 0 warnings`；`pnpm run build` `159 modules` 通过 |
| Release 双产物 | `D:\.cargo-target\anchor-vault\release\anchor-vault.exe`（`27,657,216 B`）与 `mail-bridge.exe`（`2,402,816 B`）；扫描 `load_or_create_dev=0`、`vault.master=0`、`CryptProtectData=0`、`CryptUnprotectData=0` |
| 依赖与源码红线 | `cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite -> anchor-vault`；`NET_BLOCKED_DEPS=0`；`src/` 0 `fetch`/`XHR`/`WS`/Emoji/渐变/`localStorage` 存业务数据；`CommandPalette.svelte` `revealSecret=0` |
| 离线 HTML 胶囊 | 空壳 `packages/mobile-capsule-ui/dist/capsule-shell.html`（`39,953 B`）；Chrome Headless `file://` 20/20 解锁（`40,456 B < 300KB`、`p50=167ms`、`p95=232ms`、`peak_extra_heap=0.95 MiB`、0 外连 / 0 XSS） |
| 双主题 CDP | `1600×1000` & `1280×800` × Dark/Light 共 **36 视图快照** `allP3bPassed=true`、`44/40/32/28px` 定高零抖动、`minRatioObserved=4.94`、`minVisibleFontPxGlobal=11.5`、`lowContrast=0`、`rightDrawer<=1`、`externalNetworkCount=0`、`consoleErrorCount=0` |

---

## 二、已交付里程碑与代码地图（Phase 0 -> V0.5）

| 里程碑 | 关键 Commit | 核心落盘模块 |
| :--- | :--- | :--- |
| **Phase 0–1B (V0.1)** | `94582cb` / `d0757f0` | SQLCipher 7 张 CH-02 真相表 + `staging_proposals`（`0001`–`0003`）、Argon2id/HKDF 信封锁屏、隐私剪贴板、风控/图谱引擎、五大主视图 + 底部 IDE 控制台 |
| **Phase 2A (邮箱中枢)** | `3f962e6` | 独立网络隔离 sidecar `crates/mail-bridge/`（SOCKS5 + Win32 SSPI TLS）、`html5ever` 零追踪阅读器、多 OTP 脱敏加盐回执、本地 Ollama 探测 |
| **Phase 2B (V0.2)** | `7e3c439` | 5 邮件通道（XOAUTH2 / Cloudflare Worker / 单次受控栅格远图）、无盘 Ed25519/RSA-4096 SSH 工坊、Win32 句柄级防 TOCTOU 粉碎、`⌘V` 全局 5 格式粘贴编译 + `storageState.json` Cookie TTL |
| **P2C-POLISH (V0.2.5)** | `6062292` | `MutationReceipt` 统一投影、`navigationStore` 单右抽屉互斥与 `Esc` 栈、`commands_ch02.rs` 拆为 `src-tauri/src/commands/{mod,security,vault,staging,mail,p2b_tools}.rs`、全屏 `>=11.5px` 与零值去红 |
| **Phase 3A (主权灾备)** | `6fccbbd` -> `05de339` | `sqlcipher/repo/` 7 域子模块拆解、`0006_phase3.sql`（关 FK 保审计子行与 3 索引重建 `staging_proposals` 纳入 `sync_conflict`）、自研 2048 词 BIP-39（`core/bip39.rs`）、v2 双槽信封（`DbKey+ColdRootKey`）+ `VaultProcessLock`（Win32 `LockFileEx`）、两阶段 `.pending` 防变砖 `rekey`、30 步一致快照与跨代重加密回滚、`.avbackup` 24 词异机复活与 `device_id` 重铸、迁移前强制快照门、防锁定导出、`packages/mobile-capsule-ui/` `<300KB` 纯 JS `Scrypt(32768/8/1)` 离线自解密 HTML 胶囊；`oc-sol6.2` 25 项阻塞缺陷全清 |
| **Phase 3B + 路线 A (V0.5)** | `aa384ac` -> `d87c7b4` | 零新 crate Win32 原生文件/目录选择器与打开所在目录（`core/os_dialog.rs`）、5 步 `ImportWizard.svelte`（CSV / 1Password `.1pux` / Bitwarden `.json` / Chrome `.csv` + `Q2-A` 3 类消歧 + 单事务防改绑/防手改幂等回滚 + 脱敏防公式注入失败 CSV）、零外连本地文件夹 Ed25519 `.avdelta` 增量同步（拒 UNC/远程映射盘、默认 `exclude_mail_messages=true`、乱序/缺块等待、分叉隔离、单事务冲突入闸 + `IdeConsole` 左右并排 Diff 卡 + `ViewVault` `[同步冲突]` 琥珀角标）、解锁静默后台 24h 冷块 GC；**路线 A 用户减负**：`SettingsPanel` 4 顶部分段 Tab + 清 `S6` 演示开关 + 人话文案、`CommandPalette` 一步私拷密码与 Rust 侧纯零明文 TOTP（`core/totp.rs` + `UsageKind::TotpCopy`）；`oc-sol6.2` B1–B3 全清 |

---

## 三、已拍板决策与不可违背红线（勿重复询问）

1. **零外连与网络隔离**：`anchor-vault` 主 crate 严禁泛用外连库（`reqwest`/`hyper`/`rustls`/`ureq`/`surf`/`tokio-tungstenite`）；`tauri.conf.json` CSP 锁死 `connect-src 'none'`；唯一受控网络隔离边界为 `crates/mail-bridge/`。
2. **零 DPAPI / Windows Hello Option A**：严禁 `CryptProtectData`/`CryptUnprotectData` 或读取浏览器加密 Cookies；Windows Hello 诚实保持 `disabled_no_dpapi`。
3. **零明文与零信任入库**：敏感原文只进 `ColdStore`（`SHA-256 + Zstd + XChaCha20-Poly1305`），外部 Agent/解析器/同步冲突只能写 `staging_proposals` 经人工审单入库；TOTP 私拷必须在 Rust 侧计算（`UsageKind::TotpCopy`），长期种子不入 WebView。
4. **桌面建筑与第一性原理 UX 铁律**：五主视图 + 底部 IDE 控制台（`44/40/32/28px` 定高、0px 抖动、单右抽屉 `<=1`、`>=11.5px`、双主题 WCAG AA `>=4.5:1`、0 Emoji、0 容器渐变、0 `✓✕✎`）；生产界面严禁残留开发演示开关或暴露内部工程术语。
5. **反内卷审查纪律（人类最新指令）**：面向真实用户交付价值，拒绝为做而做的反复微调；每阶段 **One-Shot Review Cap**（单次精简终审，仅拦真实数据损毁 / 安全红线突破 / IPC 契约失配 / 主用户流坏链，理论级极端假设归入 `NON_BLOCKING`）。

---

## 四、多代理编排与踩坑备忘

- **指挥官**：`agy --model gemini-4-hydrogen-xhigh --mode accept-edits --dangerously-skip-permissions`（负责建隔离 worktree、派工、合入与全量验证；重编码全派 `opencode`）。
- **后端 Worker**：`opencode run --standalone --auto --model oc/deepseek-v4.1-flash#max`（Windows PowerShell **必须**通过 UTF-8 管道 `Get-Content -Raw -Encoding UTF8 '<prompt>' | opencode run ...` 喂入，避免挂起）。
- **前端 Worker**：`opencode run --standalone --auto --model oc/muse-spark-1.3-contributor#xhigh`。
- **异构红队 Judge（锁定，未经人类批准勿换）**：`opencode run --standalone --auto --model youzi/gpt-6.2-sol#max`（提示词必须附关键函数精确行号、绝对路径与单次读取 `<=150` 行约束，防止上游长 stdout 超时）。

---

## 五、待办与下一步入口（PLANNED）

### 待人类确认 / 真机抽验
- 审阅并签收 V0.5 验收报告（`human_signoff: PENDING`）：
  - `C:\Users\Administrator\.gemini\antigravity\brain\6a2bfbd6-5859-4cda-bf66-9b2e70b82f13\PHASE_3A_ACCEPTANCE_REPORT.md`
  - `C:\Users\Administrator\.gemini\antigravity\brain\6a2bfbd6-5859-4cda-bf66-9b2e70b82f13\PHASE_3B_ACCEPTANCE_REPORT.md`
- 可直接运行 `D:\.cargo-target\anchor-vault\release\anchor-vault.exe` 真机体验：Win32 原生文件/目录框、5 步导入向导、4-Tab 设置、本地文件夹同步、`⌘K` 一步私拷密码/TOTP，以及将导出的离线 `.html` 胶囊传手机验证 iOS Safari 20 次离线解锁。

### Phase 4（V1.0）范围预览（等人类拍板后启动）
依据 `00_master_outline.md` / `CH-04` / `CH-05` / `CH-07` / `CH-17` / `CH-18`：
1. **受限双向本地 MCP Server**：单写队列入 `staging_proposals`、`mail_messages`/OTP 物理硬拦截不可读、Schema 版本化、设置页一键生成 MCP JSON 配置；
2. **`av exec` 60 秒盲句柄注入**：CLI 子进程凭据注入，零明文输出/落盘；
3. **搜索 MCP 与 IP 出口健康沙盒**（默认零外连，显式授权边界）；
4. **Windows Named Pipe `ssh-agent`**：直接从已解锁 `VaultRuntime` 提供无盘 Ed25519/RSA-4096 签名；
5. **零网络脱敏诊断导出**（CH-17）及按需规划 `packages/browser-bridge/`（MV3 Native Messaging `<30KB` 零网络权限插件）。

---

## 六、接手速检命令

```powershell
# 1. 基线与工作区卫生
git status -sb; git worktree list; git log -n 5 --oneline

# 2. 全量编译与单测（基线：mail-bridge 46 passed, anchor-vault 391 passed）
cargo check --manifest-path src-tauri/Cargo.toml --tests
cargo check --manifest-path src-tauri/Cargo.toml --release
cargo test --manifest-path crates/mail-bridge/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 3. 前端类型检查与打包
pnpm exec svelte-check --tsconfig ./tsconfig.json
pnpm run build

# 4. 依赖安全核验（openssl-sys 仅经 rusqlite）
cargo tree --manifest-path src-tauri/Cargo.toml -p anchor-vault -i openssl-sys
```
