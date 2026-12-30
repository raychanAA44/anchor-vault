<!-- PROGRESS_REDIRECT_20261229 -->
> **历史看板归档提示（2026-12-29 · `RD-20261229-01`）**：本文件正文为 2026-12-17（`v1.5 @ 89ad826`）历史阶段快照，仅作沿革留档。最新实时进度与 `master` 基线请一律查阅 **`AVOffice/state/CURRENT.md`**、**`D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\ops\CURRENT_STATE.md`** 与 **`80-研发/README.md`**（现已推进至 **`v2.6.0` @ `206e2e2` / `Schema v12` / `239/239` IPC / `SPEC v7.7` / `897/0/2` 回归**）。

# PROGRESS · Anchor Vault (`mm`) 研发进度看板

> **现行 SSOT（2026-12-17 对齐）**：`idea/00-AnchorVault现行真源/SPEC.md`（v7.0）、`ARCHITECTURE.md`（v2.0）、`M00–M06` 与《`AnchorVault_AI凭据平台研发总手册_v2.0.md`》；历史 SSOT 锚点 `00_master_outline.md`（v4.4）留存备查。
> **归档说明**：原 V2.1 协作底座脚本与历史配置已完整归档于分支 `archive/v2.1-collab-hub`（`5624fa1`）。
> **当前状态快照（2026-12-17 · HEAD `89ad826`）**：Wave R1–R4 与 v1.0 闸口 100% 封板；**Wave R5（v1.5）已合龙出包，待 Judge 干净 Win11 一次性终验后合并 `master`**（`Schema v10`、全量测试 `656 passed / 0 failed / 1 ignored`、`# ALLOW_V4_NET: 11/11`、跟踪 `.exe` 为 `0`）。下一波次 **Wave R6（v2.0）与 Wave R7（v2.5）保持冻结预留，未启动**。最新 v1.5 出包与封板实录见第四节。

---

## 一、历史基座与视觉壳现状（诚实边界）

### 后端基座（已筑底，业务读写待接通）
- [x] **[DONE] CH-02 契约与底层加密骨架**：`schemas/ch02/*.schema.json`、`entities.rs`、`0001_ch02.sql`（7 张 CH-02 基础真相域表，含分组/关联物理子表共 10 表）、`SqlCipherDb`（ADR-001 `bundled-sqlcipher-vendored-openssl`）、`crypto.rs`（`Argon2id`/`HKDF`/`ZeroizeOnDrop`）、`cold.rs`、`fingerprint.rs`、`contract_tests.rs`。
- [ ] **[GAP] 业务空心化与双模型未收口**：`commands_ch02.rs` 查询当前多为 `NotImplemented`；仍遗留 V0.1 `GraphStore` / `hot.rs` / `commands.rs`；`keys.rs` 使用随机 dev key，`lib.rs` 首启仍灌 `mock_vault_v01.json`。

### 视觉轨 S0–S6（2026-11-30 交付：**视觉壳 / Mock 态**）
- [x] **[MOCK_SHELL] S0–S3 视觉壳**：`TopBar`、`BottomBar`、`ViewOverview`、`ViewVault`、`ViewRegister` 组件骨架落位（组件层 **0 处真实 Tauri `invoke`**；`ViewOverview` 卡包仍含 `linear-gradient` 待去渐变；`ViewRegister` `liveOtp` 写死 `'749208'`；`ViewMail` 第五主视图尚未创建）。
- [x] **[MOCK_SHELL] S4 关联图谱**：Canvas 2D + 四滤镜 + 三布局 + Verlet 物理 + 450ms 形变 + Inspector（纯前端 Mock 图数据，换绑尚未写回 SQLCipher `field_history`）。
- [x] **[MOCK_SHELL] S5 底部 IDE 控制台**：三标签（`指令台` 7 态 FSM / `本地工具` / `外部协议`）+ 高度拖拽 `120px–60vh`（内部确定性 Mock 产物与静态提案，未接真实后端与 `staging_proposals`）。
- [x] **[MOCK_SHELL] S6 冷启动/空态/错误态/快捷键**：五步冷启动（含硬编码假 24 词）、四视图空态、顶沿错误条、键位图谱、命令面板、设置抽屉（静态安全绿灯）、锁屏视觉壳（当前任意非空密码即进）。
- [x] **[VERIFIED] S3 注册台 06 账单地址**：在默认 `196px` 控制台高度下 6 块全部可见，非渲染缺陷；详见 [docs/HANDOFF_VISUAL_S4_S6.md](docs/HANDOFF_VISUAL_S4_S6.md)。

---

## 二、v4.4 重制执行路线（当前阶段）

### Phase 0 · 止血与契约统一
- [x] **[DONE] S0-GIT**：建立 `archive/v2.1-collab-hub` 留档分支、加固 `.gitignore` 敏感文件防护、统一全仓 SSOT 文档（消除 v4.0/v4.4、`PlainSandboxStorage` 与 `rusqlite` 口径漂移）、冻结干净源码基线。
- [x] **[DONE] S0-CONTRACT**：已完成 `0002_staging.sql`（`staging_proposals` STRICT 强约束表 + `usage_events.kind`）与对应 JSON Schema、一次性冻结 P1A 写/查询/审单/风险/图谱 DTO 及 P1B 信封/锁屏 DTO（`src-tauri/src/ipc.rs`）与命令映射总表（`schemas/ch02/README.md`）、事务原子并发迁移、拆解 `graph.rs:1022` 10ms 墙钟 flaky 测试。PM 关口已放行 Phase 1A。

### 后续待放行阶段（严禁跨关口抢跑）
- [x] **[DONE] Phase 1A（V0.1 真数据闭环 · `94582cb` 已由 PM 签收放行 Phase 1B）**：`P1A-BE-CORE` + `P1A-FE-STORE` + `P1A-BE-RISK` + `P1A-FE-WIRE` + `P1A-FIX`（`P1A-FIX-BE` ∥ `P1A-FIX-FE`：SQLCipher 7 张 CH-02 基础真相域表 + `staging_proposals` 含 `0003_monotonic_version_audit.sql` 单调版本锁与批次审计、`last4`/冷块共用校验与 `Zeroizing` 解封清零、注册硬拦截与 `password_ref` 提升、前端显露竞态/pending 游标队列/显式边换绑/假入口清零）。
- [x] **[P1B-FIX · AWAITING_PM_SIGN_OFF] Phase 1B（真安全与 UX 深化 · `P1B-FIX` 清零待 PM 签收 V0.1）**：Step 1（`c2d1001` + `cb367a1`）+ Step 2（`d0757f0`）+ `P1B-FIX`（`P1B-FIX-BE` ∥ `P1B-FIX-FE`：信封路径锁/PID+原子序号临时文件/同代 `.bak` 安全恢复与改密零覆写清除旧 `.bak`、首次 `forge` 原子回滚可重试与 `dev_migration.pending` 续办清理、跨 Rust `session_epoch` 阻断锁屏后迟到会话安装、Win32 `HWND_MESSAGE` 预分配+单次 `OpenClipboard` 序列号/SHA-256 校验+`copy_gen`+占用重试、`vaultStore` `sessionEpoch` 防回填、锁屏卸载 `IdeConsole`、手动锁核实后端 `vault_lock`、TOTP 30s 跨周期作废重算、注册台真 3s 倒计时确认门、`IdeConsole` 真实后端查询驱动、双主题 `.mx-zero`/`.block.unchecked`/`.prompt-run:disabled` 清零透明度）。`118 passed / 0 failed / 1 ignored`、Release 扫描 `load_or_create_dev=0` / `vault.master=0`、`svelte-check` 0 err / 0 warn、`1600×1000` & `1280×800` 双主题 CDP `lowContrast=0`（最小 `4.94:1`）、`overflowX/Y=false`、`console_errors=0`，停机待 PM 正式签收 V0.1（严禁跨关口启动 Phase 2A）。
- [x] **[P2A-FIX · AWAITING_PM_SIGN_OFF] Phase 2A（邮箱中枢与本地智能 · `P2A-FIX` 清零待 PM 签收 Phase 2A）**：契约冻结（`c78810b`）+ 批 1（`801864e`）+ 批 2（`1a98f8a`）+ `P2A-FIX`（`P2A-FIX-BE` ∥ `P2A-FIX-FE`：Windows 原生 `windows-sys` SSPI Schannel 握手强制 `SCH_CRED_MANUAL_CRED_VALIDATION` / `ISC_REQ_MANUAL_CRED_VALIDATION` + 离线校链 `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE`；`bridge.rs` 重解析点/临时目录/Windows DACL 校验与 `CREATE_SUSPENDED` → Job Object → 注册表登记 → `ResumeThread` 无空窗启动；`mail-bridge` stdin `1 MiB` 限长与仅 `127.0.0.1` 回环例外；同步失败回写与 OTP 私拷同锁复核 `session_epoch` + `channel_version`；`sanitize.rs` `html5ever` DOM 节点/属性/CSS `url()` 精准拦截计数；多 OTP 全量脱敏 + 解锁事务化存量修复与 `mail_messages_fts` 重建 + 通用入口硬拒 OTP/EML/正文/阅读副本/模板冷块 + OTP 加盐不可逆回执 + 心跳/锁前过期 OTP 回收保留阅读副本 + `cache_days == 0` 仅元数据边界；`password-hmac/v1` 坏冷块不标完成可重试；Ollama 严格 `HTTP/1.x 200` + JSON `models` 数组校验；前端 `markMailRead`/`createAppealFromMail`/`MailMessage.is_read`/`AppealLog`/`Page<T>` 类型对齐、`IdeConsole` `1.5s` 暗金 Diff 脉冲褪去并保留 `Ctrl+Z` 撤销快照、`SettingsPanel` 强制代理隔离只读策略与缓存窗口直连通道持久化）。门禁实证：`cargo check --workspace` 与 `--tests` 0 err / 0 code warn、`mail-bridge` `14 passed / 0 failed`、`anchor-vault --lib` `179 passed / 0 failed / 1 ignored`、`cargo build --release --workspace` 过（`anchor-vault.exe` `load_or_create_dev=0` / `vault.master=0`）、`cargo tree -p anchor-vault -i openssl-sys` 仅经 `rusqlite`（0 泛用 HTTP/TLS/IMAP 依赖）、`svelte-check` 0 err / 0 warn、`vite build` 过、Chrome CDP `1600×1000` & `1280×800` × Dark/Light 五主视图+设置 `lowContrast=0`（最小 `4.94:1`）、`44/28px`、`overflowX/Y=false`、`consoleErrors=0`、`IdeConsole` 1.5s 脉冲自褪后 `Ctrl+Z` 真撤销、`SettingsPanel` 只读代理策略。**立即停机待 PM 签收 Phase 2A，严禁启动 Phase 2B。**
- [x] **[P2B · AWAITING_JUDGE_SIGN_OFF] Phase 2B（V0.2 收官：5 通道扩展、受控远图、无盘 SSH 工坊、句柄级粉碎与全局粘贴编译）**：
  - **P2B-CONTRACT（`8c0e3a9`）**：冻结 `mail_channels.schema.json`、`shred_receipts.schema.json`、`field_catalog.schema.json`、`0005_phase2b_channels_whitelist.sql`（事务外 `PRAGMA foreign_keys = OFF` 防 `ON DELETE SET NULL` 误删 + 完整度与 `PRAGMA foreign_key_check` 0 违规后恢复 `ON`）、`MailCredentialKey` (`v0`/`v1` AAD)、`VaultRuntime` 挂起态/单飞刷新/粘贴瞬态槽/SSH 单并发守卫、以及 Batch 1/2 全量 IPC DTO 与 `src/lib/types.ts`。
  - **Batch 1（`f2184e4` · `P2B-BE-MAIL-EXT` ∥ `P2B-FE-MAIL-EXT`）**：`crates/mail-bridge` 双向 `frame_version: 1` 定长分帧（`<= 4 MiB` 分配前硬限）、SOCKS5+Win32 SSPI 同步 HTTP/1.1（`https://` `:443`、禁 IP 字面量/私网/回环、0 重定向、禁压缩）、`XOAUTH2`、Gmail/Outlook OAuth2 单飞刷新与回调绑定、Cloudflare 只读 Worker、单次受控代理拉取栅格远图（`PNG/JPEG/GIF/WebP` 魔数校、禁 `SVG`、`<= 2 MiB`/图、`<= 20` 图、`<= 8 MiB`/封、`<= 32M` 累计动画帧像素、`<= 30s` 超时回收）、`egress_private_ip_blocked` 默认关闭 Fail-Closed 门禁；前端解锁 5 通道表单与单次授权 `data:` 远图 `<iframe sandbox="">`（切信/锁屏即毁）。
  - **Batch 2（`P2B-BE-SSH-SHRED-PASTE` ∥ `P2B-FE-SSH-SHRED-PASTE`）**：纯 Rust 无盘 Ed25519 / RSA-4096 SSH 工坊（`ed25519-dalek` + `rsa` 仅生成与 RSA-SHA2 签名禁 PKCS#1 v1.5 解密 + `ssh-key`，`spawn_blocking` 并发 `<= 1` + `session_epoch` 丢弃迟到产物，OpenSSH `SSHSIG` 挑战签名 + `CloudAccount.servers[].ssh_key_id` 大小写敏感跨组审计）；白名单目录只读扫盘（0 冷块写入、拒系统目录/盘符根/重解析点）+ `staging.rs` 同事务签发整文件可恢复 `shred_receipts` + Win32 `NtOpenFile` 逐级相对句柄固定与排他 `ShareAccess=0` 防 TOCTOU 粉碎（拒重解析点/多硬链/`FindFirstStreamW` 额外 ADS、三遍各 `FlushFileBuffers` 后 `SetFileInformationByHandle(FileDispositionInfo)` 按句柄删除）；`⌘V` 全局粘贴编译（5 类格式识别、Playwright `storageState.json` 按 Unix 秒判定 `-1`/过期/临期/有效 Cookie TTL、120s 单用内存瞬态槽、`lock()` 即清零）与前端 SSH 工坊抽屉 / `onpaste` 编译条 / 注册台 Cookie TTL 告警 / 设置页 `07` 扫盘粉碎区。
  - **合并后全量门禁实证**：`mail-bridge` `43 passed; 0 failed; 0 ignored`；`cargo check --manifest-path src-tauri/Cargo.toml` 0 错 0 警；`anchor-vault --lib` `236 passed; 0 failed; 1 ignored`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`；0 `reqwest`/`hyper`/`rustls`/`ureq`/`surf`/`tokio-tungstenite`；Release 双产物（`anchor-vault.exe` `23,619,584 B` / `mail-bridge.exe` `2,403,328 B`）均 `load_or_create_dev=0` / `vault.master=0`；`svelte-check` `0 errors and 0 warnings`、`vite build` 过；`src/**` 静态扫描 0 违规、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；Chrome Headless CDP `1600×1000` & `1280×800` × Dark/Light 五主视图 + SSH 工坊抽屉 + 邮件 5 通道抽屉 + 设置面板（28 项全检）`44/40/32/28px` 定高零偏移、`overflowX/Y=false`、`lowContrast=0`（最小 `4.94:1`）、`consoleErrors=0`、`pasteInputBypass` 通过。
  - **P2B-FIX（`P2B-FIX-BE` ∥ `P2B-FIX-FE` · `oc-sol6.2` 终审 `B1`–`B10` 外科闭环）**：`B1` OAuth 冷块写失败与 CAS 冲突统一汇入 `mark_mail_channel_reauth_required_cas` 且合并标记失败上下文；`B2` `mail-bridge` 与主进程 `BridgeIo` 改为 `BoundedVecWriter` 分配前 `4 MiB` 硬拦截 + `send_request` 写入看门狗超时强杀回收子进程；`B3` 拒绝同值重复 `Content-Length` 头；`B4` `parse_oauth_callback` 取消尾斜杠剥离改精确比对；`B5` GIF/动画 WebP 按完整逻辑画布面积×帧数计入 32M 像素上限；`B6` `execute_shred` 禁用 `FILE_SHARE_DELETE` 并全程持有根及中间目录句柄 `Vec<OwnedHandle>` 至按句柄删除结束；`B7` 领取粉碎回执前校验实体当前 `attributes_json` 活跃 `SecretRef` 指向 `cold_blob_id`；`B8` 解锁/开库自动调 `fail_orphaned_shredding_receipts("SHRED_INTERRUPTED_BY_LOCK_OR_CRASH")` 收口滞留 `shredding` 并配合 `with_session_epoch` 防陈旧写回；`B9` `vault_commit_paste_slot` 在 `with_session_epoch` 临界区内原子取槽核验代次；`B10` `MailChannelView.proxy_egress_private_ip_blocked` 改为必填 `boolean`。
  - **P2B-FIX 复验基线**：`mail-bridge` `46 passed; 0 failed; 0 ignored`；`cargo check` 与 `--tests` 0 错 0 警；`anchor-vault --lib` `250 passed; 0 failed; 1 ignored`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`（Windows 目标 0 `reqwest`/`hyper`/`rustls`/`ureq`/`surf`/`tokio-tungstenite`）；Release 双产物（`anchor-vault.exe` `23,585,792 B` / `mail-bridge.exe` `2,392,576 B`）`load_or_create_dev=0` / `vault.master=0`；`svelte-check` `0 errors and 0 warnings`、`vite build` 过；`SRC_SCAN_HITS=0`、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；28 项双主题 CDP `lowContrast=0`（最小 `4.94:1`）、`44/40/32/28px`、`overflowX/Y=false`、`consoleErrors=0`、`pasteInputBypass` 通过。**停机待 `oc-sol6.2` 终审签收 Phase 2B。**
- [x] **[DONE] `P2C-POLISH`（V0.2.5 咬合缝合 + 审美精修 + 命令层拆解，0 新依赖 / 0 SQL 迁移 `schema_version=5`）**：
  - **Wave 0 (`P2C-CONTRACT` · `5933c1a`)**：冻结 `MutationDomain`/`MutationReceipt`、`OverviewConflictItem`/`CookieTtlAlertItem`、`EntityCookieTtlSummary`、`ShredReceipt.recoverable_valid`/`invalid_reason`、`PastePrefillHint` 及 `schemas/ch02/{field_catalog,shred_receipts,staging_proposals}.schema.json` 与 `src/lib/types.ts`。
  - **Wave 1 (`P2C-BE-CORE` ∥ `P2C-FE-BASE` · `8e9a235`)**：`risk.rs` + `repo.rs` 对齐 `RiskWorld`（含 `CloudAccount` SSH 复用）与零冷块 `cookie_ttl_alerts`；`paste_compiler.rs` + `staging.rs` 补全 5 类无密 `prefill` 与 `commit_slot_with_pwd_hmac`（`target_entity_id` 更新写 `session_state_ref` + `cookie_ttl_summary`）；`repo.rs` 新增 `enrich_shred_receipt_validity` 与 `next_mutation_revision`；前端新建 `navigationStore.svelte.ts`（单右侧抽屉互斥槽、`returnStack`、仅非密 `mailChannelDraft`、`Esc` 栈与焦点归还）与 `consoleStreamStore.svelte.ts`（按 `run_id` 隔离），`vaultStore.svelte.ts` 集中 `applyMutationReceipt` 与锁屏双清零，`app.css` 预留 `#app` 5 行 Grid 粘贴条行位与双主题 `--drawer-scrim`/`--z-drawer`/`--z-notice`。
  - **Wave 2（4 路隔离 worktree 并行：`P2C-BE-CMD` ∥ `P2C-FE-SHELL` ∥ `P2C-FE-VIEWS-A` ∥ `P2C-FE-VIEWS-B`）**：
    - `P2C-BE-CMD`：`commands_ch02.rs`（`4050` 行）按 Option A 拆为薄门面（`6` 行 `pub use crate::commands::*;`）+ `src-tauri/src/commands/{mod,security,vault,staging,mail,p2b_tools}.rs`（共 `4481` 行），所有写命令响应填充 `MutationReceipt`（含 `ExecuteShredResponse.mutation_receipt`），`vault_commit_paste_slot` 接入 `commit_slot_with_pwd_hmac`。
    - `P2C-FE-SHELL`：`.paste-bar` 迁入 `#app` Grid 第 3 行（`pasteBar.bottom <= ideConsole.top`）并补目标实体选择与无密 `prefill`；修复 `SettingsPanel` `#L481` `shred_failed` 误报及 `recoverable_valid === false` 禁点、升级分节标题至 `14px` 雅宋并折叠低频参数；`IdeConsole` 接入 `consoleStreamStore`、`applyMutationReceipt` 与 `[去设置执行粉碎]`；`NoticeBar` 对齐 `--z-notice` 与 `>=11.5px`。
    - `P2C-FE-VIEWS-A`：`ViewOverview` 零值去红（`0 Conflict` 用 `--t-3`）并展示 `conflict_items`/`cookie_ttl_alerts` 直达；`ViewVault` 补 `CloudAccount.servers[]` 与 `ssh_key_id` 绑定、SSH 工坊 `[绑定到云主机]`、`18px` 雅宋主标/`13px` 等宽凭据与单抽屉互斥；`ViewGraph` 消费 `focusVaultId` 自动选中 `.inspector` 并接入统一 `Esc` 栈。
    - `P2C-FE-VIEWS-B`：`ViewRegister` 拆分真实 `BrowserContainer` 与独立 `proxy_node` 选择、消费 `registerHandoff` 与 `PastePrefillHint`、合并单条状态发丝沿并收敛 `--gold`；`ViewMail` 增加 `[在注册台继续]`、`egress_private_ip_blocked` `[配置此代理]` 与 `[返回邮件重试]`、非密 `mailChannelDraft` 双向同步、`--drawer-scrim` 替换纯黑幕、`.rules-card` 收拢与侧栏 `>=12px` 雅宋。
  - **Wave 3 合并全检实证**：`cargo check --manifest-path src-tauri/Cargo.toml --tests` 0 错 0 警；`mail-bridge` `46 passed; 0 failed; 0 ignored`；`anchor-vault --lib` `263 passed; 0 failed; 0 ignored`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`（0 泛用 HTTP/TLS/IMAP 依赖）；Release 双产物（`anchor-vault.exe` `23,741,440 B` / `mail-bridge.exe` `2,402,816 B`）`load_or_create_dev=0` / `vault.master=0`；`svelte-check` `0 errors and 0 warnings`、`vite build` 过；`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`、`src/` 代码违规扫描 0 命中；**31 项强化双主题 CDP 全绿**（28 项既有视图/抽屉/设置全过、最小对比度 `4.94:1`、`44/40/32/28px`、`overflowX/Y=false`、`consoleErrors=0`；Gate 29 全局可见最小字号 `11.5px` / `0` 处 `<11.5px` 蚂蚁字；Gate 30 `1600×1000` `pasteBottom=776 <= consoleTop=776` & `1280×800` `pasteBottom=576 <= consoleTop=576` 且抽屉互斥始终 `<=1`；Gate 31 `0 Conflict` Dark `rgb(172, 165, 152)` / Light `rgb(87, 80, 69)` 均非 `--err`）。
- [x] **[P3A · AWAITING_JUDGE_SIGN_OFF] Phase 3A（主权密钥、30 步快照灾备、`.avbackup`、防锁定实解与 `<300KB` 离线 HTML 胶囊全闭环，待 `oc-sol6.2` 终审签收后启动 Phase 3B）**：
  - **`3A-0`（`6fccbbd`）**：拆解 `sqlcipher/repo.rs` 为域子模块（`repo/{mod,helpers,entities,edges_groups,drafts_usage,mail,shred_whitelist,snapshots}.rs` + `repo_tests.rs`），309 测零破坏。
  - **`3A-CONTRACT`（`652bdf1`）**：冻结迁移 `0006_phase3.sql`、`staging_proposals.schema.json`、`ipc.rs`、`types.ts` 与 `Cargo.toml` 纯 Rust `zip`/`flate2`/`scrypt = "0.11"`。
  - **`3A-1`（`254f5d1`）**：自研 2048 词英语 BIP-39（`core/bip39.rs`）、`VaultEnvelope` v2 双槽（独立 `DbKey + ColdRootKey`，100% 兼容 v1）、`VaultProcessLock`（Win32 `LockFileEx`）、`ColdStore` `create_new` 无覆盖发布与全根集防竞态 24h GC、`sqlcipher` 退 WAL 换钥与无 `CREATE` 验密。
  - **`3A-2`（`1eee13f`）**：30 步同代次一致快照、`runtime.rs` 迁移前强制快照门与两阶段 `.pending` 防变砖 `rekey`、`.avbackup` 24 词异机复活、`packages/mobile-capsule-ui/` `<300KB` 零 CDN 纯 JS 自解密离线 HTML 胶囊（CSP SHA-256 + `Scrypt(32768/8/1)` + `XChaCha20-Poly1305` + `fflate` + TOTP）与全量 Phase 3A IPC。
  - **`3A-3`（`9699447`）**：补齐 `export_portable_archive` 防锁定语义（`include_secrets=false` 剥离指针且返回 `0`；`include_secrets=true` 经 `ColdStore` 实解密料写入无 `_ref` 语义键、硬拒只读邮件/OTP 冷块、CSV 公式中和并补齐 3 项单测）；完成 `3A-3-FE` 主权前端全闭环（`vaultStore` 12 条 3A IPC 与安全预览态、`ColdStart` 24 词 4×6 网格 + 10s 倒计时 + 3 词抽检与内存擦除、`LockScreen` 主口令/24 词/`.avbackup` 三通道、`SettingsPanel` 主权信封/`disabled_no_dpapi` 诚实槽位/两阶段防变砖轮换/30 步快照与冷块 GC/`.avbackup` 与防锁定导出/`<300KB` 离线 HTML 胶囊）。
  - **`P3A-FIX`（`P3A-FIX-BE` ∥ `P3A-FIX-FE` · `oc-sol6.2` 终审 25 项去重阻塞项 `A-B1..15` + `B-B1..12` 全闭环）**：
    - 后端安全与存储闭环（11 文件）：`A-B15` `Zeroizing`/`ZeroizeOnDrop` 全覆盖（`bip39.rs`/`RotationBaseline`/`unwrap_snapshot_db_key`）；`A-B10` v2 AAD 绑定 `hkdf_salt` 与槽位配置含历史升级；`A-B5` Windows `MoveFileExW(WRITE_THROUGH)` + `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS)` 与 `ColdStore` 同哈希发布持久化同步不吞错；`B-B1` `0006` 迁移全路径恢复并验证 `PRAGMA foreign_keys = ON`（失败使连接 `poisoned` 失效）；`A-B4` 跨进程 `VaultProcessLock` 覆盖解锁/恢复/快照/GC/换钥/回滚/`.avbackup`；`A-B3` 未验真旧主信封不覆写 `.bak`、完整 `open_session` 前不删 `.pending`、已有金库绝不回退空建库；`A-B1`/`A-B2`/`B-B4` 共享单步原子换库协议、回滚排空 WAL 并用当前活跃 `DbKey` 重加密快照库保留当前双凭据、`envelope_sha256` 纳入 `manifest.seal` 认证；`A-B6`/`A-B14` `.avbackup` 内存拒绝明文 SQLite 与坏冷块（零明文暂存）、目标切换前全引用预检防缺块/同哈希异密文冲突、导出限额对齐；`A-B7`/`B-B2`/`B-B3`/`A-B12` `.staging-<id>` 原子构建、全引用冷块 `verify_blob_integrity` AEAD 验真、`open_session` 将 `PreMigration` 记录纳入 `0006` 同事务并作为不可跳过致命门、GC 持锁复核 `in_flight`/`mtime`/根集全面 fail-closed 与精确 `>= 24h` 保留边界；`A-B13` 回滚与恢复协调 `snapshot_records`；`A-B8`/`A-B9`/`A-B11` `vault_rotate_passphrase` v2 硬拒零计数、24 词重设推进 `generation` 并更新 `.bak` 退役旧代次快照、换钥同锁递增 `session_epoch` 与 `create_snapshot` 同锁取密钥。
    - 前端闭环（3 文件）：`B-B11` `ColdStart.svelte` 新增 `step3CountdownDone` 守卫彻底消除 10s 倒计时归零无限重置；`B-B12` `LockScreen.svelte` 浏览器预览态诚实反馈不伪切解锁，Tauri 模式 `await bootstrap()` + `sessionEpoch` 双校验失败不吞错；`B-B6` `SettingsPanel.svelte` `size_bytes === 0` 预览态诚实展示待测算不假标达标。
  - **Phase 3A `P3A-FIX` 终验实证**：`cargo check --manifest-path src-tauri/Cargo.toml --tests` 0 错 0 警；`mail-bridge` `46 passed; 0 failed; 0 ignored`；`anchor-vault --lib` **`342 passed; 0 failed; 1 ignored`**（含全部新增回归单测）；Release 双产物（`anchor-vault.exe` `25,915,904 B` / `mail-bridge.exe` `2,402,816 B`）均 `load_or_create_dev=0` / `vault.master=0` / `CryptProtectData=0` / `CryptUnprotectData=0`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`（`NET_BLOCKED_DEPS=0`）；`svelte-check` `0 errors and 0 warnings`、`vite build` 过（`157 modules`）；`src/` 违规扫描 `0` 命中、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；`verify-capsule.mjs` 20/20 `file://` 通过（`40,456 B`、`p50=351ms` / `p95=397ms`、`peak_extra_heap=0.93 MiB`、0 联网/0 错误/0 XSS）；扩展双主题 CDP（`cdp_verify_p3a.mjs`，`1600×1000` & `1280×800` × Dark/Light）`allP3aPassed=true`（28 视图快照、`minRatio=4.94`、`minVisibleFontPxGlobal=11.5`、`lowContrast=0`、`overflowX/Y=false`、且 `p3aBB11Pass=true`、`p3aBB12Pass=true`、`p3aBB6Pass=true`、`externalNetworkCount=0`、`consoleErrorCount=0`）。**停机待 `oc-sol6.2` 复审签收 Phase 3A，严禁启动 Phase 3B。**
- [x] **[P3B · AWAITING_JUDGE_SIGN_OFF] Phase 3B（5 步导入向导、Ed25519 `.avdelta` 多端同步与路线 A UX 减负全闭环，待 `oc-sol6.2` 终审签收后启动 Phase 4）**：
  - **`3B-CONTRACT` / `3B-PREP`（`aa384ac` / `4a455f0`）**：冻结导入向导、`.avdelta` 增量同步与原生 OS 文件/目录选择器 IPC 契约，扩展同步上下文、导出路径守卫与暂存事务接缝。
  - **`3B-1` / `3B-2` / `3B-BE`（`d716084` / `057b666` / `576ff7a`）**：4 格式导入向导解析（1Password/Bitwarden/KeePass/Chrome CSV）、Q2-A 碰撞聚类、60s 整批原子回滚与安全 CSV 导出；零外连 Ed25519 `.avdelta` 多端同步、待应用队列、分叉隔离与冲突入 `staging_proposals` 暂存表。
  - **`3B-FE-STORE`（`e4b2360`）**：`appState` / `navigationStore` / `vaultStore` 接通全部 18 条 Phase 3B IPC、`importWizardOpen` / `focusSyncConflict` 导航联动、预览态回退与突变自动刷新。
  - **`3B-FE-IMPORT-SYNC`（`17f4753` 合并于 `e0dd853`）**：新增 `ImportWizard.svelte` 5 步导入向导与历史整批回滚、`IdeConsole.svelte` 左右并排 `sync_conflict` Diff 卡与逐字段三态裁决、`ViewVault.svelte` `[同步冲突]` 兄弟徽章与导入入口、`EmptyState.svelte` / `ColdStart.svelte` 搬家直达及 `App.svelte` 挂载。
  - **`3B-FE-UX-ROUTE-A`（`f94b486` 合并于 `e59be4e`）**：`SettingsPanel.svelte` 4 顶部分段 Tab 收束、移除 S6 演示实验室、全原生选框与打开所在目录、人话文案 + `<details>` 技术详情、本地共享文件夹同步与高级迁出折叠；`LockScreen.svelte` 原生 `.avbackup` 选框；`CommandPalette.svelte` 移除 S6、补导入入口与资产一步私拷密码/TOTP；`i18nVisual.ts` 词条同步。
  - **Phase 3B Stage 2 终验实证**：修复 `$effect` 响应式环与 Light 主题 `--warn`（`#754403`）/按钮状态过渡对比度；`cargo check --manifest-path src-tauri/Cargo.toml --tests` 0 错 0 警（`release` 编译 `anchor-vault` 另存在 `runtime.rs:33` 既有一条 `unused import: VaultKeys` 告警）；`mail-bridge` `46 passed; 0 failed; 0 ignored`；`anchor-vault --lib` 未改 Rust 源码于 `576ff7a` 基线实测 **`383 passed; 0 failed; 1 ignored`**；Release 双产物（`anchor-vault.exe` `27,686,400 B` / `mail-bridge.exe` `2,402,816 B`）`load_or_create_dev=0` / `vault.master=0` / `CryptProtectData=0` / `CryptUnprotectData=0`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`（`NET_BLOCKED_DEPS=0`）；`svelte-check` `0 errors and 0 warnings`、`pnpm run build` 过（`159 modules`）；`src/` 违规扫描 `0` 命中、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；`verify-capsule.mjs` 20/20 `file://` 通过（`40,456 B`、`p50=167ms` / `p95=232ms`、`peak_extra_heap=0.95 MiB`、0 联网/0 错误/0 XSS）；双主题 CDP（`cdp_verify_p3b.mjs`，`1600×1000` & `1280×800` × Dark/Light 共 36 视图快照）`allP3bPassed=true`（`minRatioObserved=4.94`、`minVisibleFontPxGlobal=11.5`、`allViewChecksPass=true`、`gate29FontPass=true`、`gate30OverlapPass=true`、`gate31ZeroConflictPass=true`、`p3bSettings4TabPass=true`、`p3bCommandPalettePass=true`、`p3bImportWizardPass=true`、`p3bSyncConflictFlowPass=true`、`p3bLockScreenNativePickerPass=true`、`externalNetworkCount=0`、`consoleErrorCount=0`）。**停机待 `oc-sol6.2` 复审签收 Phase 3B，严禁启动 Phase 4。**
  - **`P3B-FIX`（`oc-sol6.2` 终审仅有的 3 项真实 P1 阻断 `B1`–`B3` 极速外科闭环 + `release` 零告警收口）**：
    - `B1`（`import_batches.rs`）：`post_versions_json` 向后兼容升级（`PostVersionsPayload::Legacy` / `V2`），随实体版本原子记录新建边提交后快照（`id`, `from_entity_id`, `to_entity_id`, `relation`, `metadata_json`, `group_id`, `version`）；`rollback_import_batch` 单事务逐条比对现行 `edges` 行，完全一致才删边，已被 `rebind_edge` 改绑或修改的边保留并作为关联端点外部依赖阻断删实体（计入 `skipped_has_dependents`），标记批次为 `partial_rollback`（新增 3 项回归单测）。
    - `B2`（`core/sync/mod.rs` + `tests.rs`）：`resolve_sync_root` 与 `reject_reparse_chain` 在任何 `symlink_metadata`/`canonicalize`/`exists` 之前先纯字符串拦截 UNC（`\\`、`//`、`\\?\UNC\`、`\\.\`、`\\?\Volume`）并在 Windows 通过 `kernel32.dll` `GetDriveTypeW`（0 新 crate）拒绝 `DRIVE_REMOTE`（`4`）与 `DRIVE_UNKNOWN`/`DRIVE_NO_ROOT_DIR`（`0`/`1`），同时兼容 `fs::canonicalize` 返回的本机盘符 verbatim 路径 `\\?\X:\...`（新增 UNC 拦截与盘符类型判定回归单测）。
    - `B3`（`core/totp.rs` + `commands/security.rs` + `CommandPalette.svelte` + `ViewOverview.svelte`）：实现零依赖纯 Rust RFC 3174 SHA-1 + HMAC-SHA1 + Base32 + RFC 6238 TOTP（`Zeroizing` 全程防护，验 RFC 6238 向量 `t=59 -> "287082"`、`t=1111111109 -> "081804"`）；`vault_private_copy` `UsageKind::TotpCopy` 分支拒收明文 `text`、强校 `cold_blob_id` 为 `target_entity_id` 当前活跃 `totp_secret_ref` 且非邮件/OTP 冷块、在 Rust 内存派生 6 位码直写隐私剪贴板并返回加盐不可逆回执；`CommandPalette.svelte` 彻底移除 `revealSecret` 与前端 JS 种子解封，`ViewOverview.svelte` `copyTotp` 同步切至 Rust `TotpCopy`（新增 4 项 TOTP 与安全分支回归单测）。
    - `Release 零告警`（`runtime.rs:33` + `core/storage/mod.rs`）：门控 `VaultKeys` / `storage::keys` 仅编译于 `debug_assertions/test`，`--tests` 与 `--release` 双零告警。
    - **复验实证**：`cargo check --manifest-path src-tauri/Cargo.toml --tests` 与 `--release` 均 0 错 0 警；`mail-bridge` `46 passed; 0 failed; 0 ignored`；`anchor-vault --lib` **`391 passed; 0 failed; 1 ignored`**；`svelte-check` `0 errors and 0 warnings`、`pnpm run build` 过（`159 modules`）；Release 双产物（`anchor-vault.exe` `27,657,216 B` / `mail-bridge.exe` `2,402,816 B`）`load_or_create_dev=0` / `vault.master=0` / `CryptProtectData=0` / `CryptUnprotectData=0`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`（`NET_BLOCKED_DEPS=0`）；`CommandPalette.svelte` 零 `revealSecret`、`src/` 违规扫描 `0` 命中、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；双主题 CDP（`cdp_verify_p3b.mjs`，36 视图快照 + `CommandPalette` 实点 `TOTP` 校验零 `vault_reveal_secret` 调用）`allP3bPassed=true`、`p3bCommandPalettePass=true`、`externalNetworkCount=0`、`consoleErrorCount=0`。**停机待 `oc-sol6.2` 复审签收 Phase 3B。**
- [ ] **Phase 4（受限双向 MCP Server）**：待 Phase 3B 经 `oc-sol6.2` 终审签收后启动（暂未开始）。

---

## 三、v0.7 重构状态与异地协作留痕（2026-12-08）

- **当前基线**：`master` 已含 v0.6 收口（`ab55c96`）、WO1/WO2 资产库与注册台深化（`d6177bf`）、v0.7 SSOT 归档（`07fe725`：`docs/01_VISUAL_AND_UX_SPEC_V07.md`、`docs/02_REBUILD_PLAN_V07.md`）与 v0.7 Phase 0 地基（`5ab3df8`，`cargo test --lib` 391 passed / `svelte-check` 0 err / 0 warn）。
- **基准 Tag**：`v0.7-phase0-pre-gemini`（异地切换或回滚锚点）。
- **当前暂停点（UX 重设计外派中）**：Phase 0 截图验收暴露 7 项 UX 缺陷，已暂停本地前端返工并将前端包交由 Gemini 重构 UX，回传后按原 CH-02 / Tauri IPC 契约接线：
  1. 开机小窗动效缺失且锁屏铺满全屏黑底 → 改为小窗（约 `480×560`）流光入场 + 贴边代码流，解锁后平滑扩为大窗（需补 `core:window:allow-set-size` / `allow-center`）。
  2. 资产详情头部与下方行重复展示名称/类型/地区/分组。
  3. 资产库顶栏 `更多 ▾` 下拉菜单堆积且遮挡 `+ 新建资产`。
  4. 资产中栏状态绿点位置错位（如 `Profile Alpha`）。
  5. 设置 `常规` Tab 与顶栏/底栏重复配置（主题、语言、隐私遮蔽、快捷键）。
  6. 设置备份快照区块说明冗余且裸露开发文件名（`snap_1 auto · #1 · v6 · auto_1.avsnap`）。
  7. 导入向导 5 步过繁且裸露 CSV 字段名 → 收敛为 2 步自动识别。
- **异地操作防冲突规约**：
  - 每次异地开工前先 `git fetch origin && git checkout master && git pull --ff-only origin master`。
  - 所有新改动（含 Gemini UX 回传接线）在独立分支（如 `feat/gemini-ux-wire`）开发，通过 `svelte-check`、`pnpm run build`、`cargo test --lib` 后再合入 `master`。
  - 打包产物（`*.zip` / `*.pdf` / 截图目录 / `*.avbackup` / `*.avsnap`）已由 `.gitignore` 屏蔽，禁止强行 `git add -f`。

---

## 四、v0.8 – v1.5 全栈主线实装进度纠偏与 PC 优先演进路线（截至 2026-12-17 · `89ad826`）

> 本节补齐 2026-12-08 之后已实际封板的全栈主线进度（**不删减前文历史账本**），当前唯一活跃主线分支为 **`feat/v6-1-fullstack-merge @ 89ad826`**（已与 `origin/feat/v6-1-fullstack-merge` 同步；严禁未经真机终验直推 `master`）。

### 4.1 已封板全栈主线（Wave R1–R4-15 + UX-2026 桌面端）
- [x] **[DONE] 云端 v0.8 R6.1–R6.6 前端合入与 2026 UX 合拢（`bb76fbd` → `74255a8` → `89f5c01` → `139541b` → `cf060df`）**：4 基础资料 + 6 域 23 子类 + 48 平台 2026 政策底座、多态翻转卡与 `FocusCardDeck`、双主题 WCAG AA、共享物理原语内聚迁入 `src/lib/shared-ux/`（`0 @anchor/`、`0 localStorage`）、6 大用户流程闭环及全部剩余面板去噪收口（`cf060df`）。
- [x] **[DONE] Wave R1–R3 全栈底座与同步内核（`bb76fbd..8d8fc92`）**：SQLCipher 顺序迁移至 `0007_v6_schema.sql`、受控 WebDAV 加密同步、局域网扫码配对、`autofill_index.enc`、`crates/anchor-mobile-ffi` 零 Argon2id 共享内核、`SyncChannelDrawer`、`SshWorkshopDrawer`。
- [x] **[DONE] Wave R4-1 ~ R4-7 伴生协议、本地推理与外向 MCP（`6fa33e4` → `cb59c18` → `b4d34fb` → `09eceb4` → `51d089e` → `cee5ee2` → `c0e3fc2`）**：`<30KB` `packages/browser-bridge` 与 Native Messaging 宿主、锁态安全 OS SSH Agent、脱敏诊断包、独立 IP 健康探测沙盒与内向 Search MCP、Named Pipe MCP + `anchor-mcp-bridge`、本地 Ollama `/api/chat` 脱敏推理、MCP `2026-07-28` `ToolAnnotations` 与 Profile 权限分级。
- [x] **[DONE] Wave R4-8 ~ R4-15 统一 AI 引擎、13 正交工具、双层政策引擎与离线 Agent 加固（`d9ec4d1` → `5f9cfac` → `4b2b638` → `02a6d36` → `3757576` → `3185248` → `1dc44ea` → `99c1429`）**：
  - `Schema v8`（`0008_ai_providers_and_traces.sql`）：统一 BYOK AI Provider（`ollama_native`/`openai_compat`/`anthropic`/`gemini`）+ Airlock 占位盲推理回填 + `AiProviderPanel`；
  - `Schema v9`（`0009_platform_policies.sql`）：双层平台政策引擎（`official_fact` / `user_override`）+ 防幻觉校验 + `PolicyPanel`；
  - 域锁 `exec.http` + 4 编码反回显 + `session.register` 四阶段事务机 + 13 正交工具注册表 + 活跃租约管理 + `NoticeBar` 三键授权与原始载荷展开；
  - `exec.cli` `env_clear()` 环境变量净室 + Windows Job Object 子进程树强杀 + `av://` 统一指针与 `secret_rotated` 零停机哈希审计 + `anchor-mcp-bridge --scan` 离线边防 CLI + L1 死循环熔断器 + Ollama `:cloud` 拦截；
  - **出网安全红线**：全仓 `# ALLOW_V4_NET:` 严格守恒 **`11/11`**，零引入 `reqwest`/`hyper`/`ureq`/`surf`/`tokio`。

### 4.1.1 v1.0 闸口 100% 封板（`cf060df` → `362b2ad` + `b73d701`）
- **结论**：v1.0 PC 端收尾闸口已 100% 封板，原 4.2 四项 P0 全部有提交实证，不再挂起。
- **提交链（按落地顺序）**：
  - `13caad6` `feat(ux-2026): guard real empty vault on overview and add 4-step collapsible StarterChecklist`（空库新手引导闭环，零 `localStorage`）
  - `5623d14` `perf(ai-provider): run vault_ai_test_provider network probe off-lock via spawn_blocking`（短持锁 + 非阻塞探测）
  - `4c897ec` `fix(ux-v1-gate): seal fake biometric reauth, add ISO QR V2-V15 and route sensitive copies via privateCopy`（封住假生物识别再验、ISO QR V2–V15、敏感复制收口 `privateCopy`）
  - `1343dfa` `fix(v1-gate-be): unify lock/quit daemon teardown and add concurrent Windows SSH Agent named pipe handling`
  - `39ddb79` `feat(v1-gate-be): implement Windows Hello + CNG TPM KSP biometric unlock and vault_verify_reauth`（真实 Windows Hello / CNG TPM KSP 解包与 `vault_verify_reauth`）
  - `a4b92c5` `feat(v1-gate-be): bundle Windows sidecars, harden DACL allowlist, and add sidecar health + MCP 4-state diagnostics`
  - `65e8685` `feat(v1-day1-be): add cold-start default primary profile guarantee and offline vault_import_day1_diagnosis`
  - `362b2ad` `feat(ux-day1): close day-1 onboarding flow, import diagnosis card, no-mail lane, MCP quick-pair and unmask guidance`
  - `b73d701` `feat(ux-v1-wire): wire Windows Hello biometric flow, real reauth, sidecar diagnostics and day-1 import report`（随 R5 并行窗口于 12-16 落地，属 v1.0 前端接线）
- **诚实边界**：代码、单测与构建已封板；Win11 干净宿主机一次性真机终验与合并 `master` 统一并入 v1.5 出包闸口执行，未执行前不宣称真机 PASS。

### 4.1.2 Wave R5（v1.5 · PC 优先首枪）已合龙封板（`adab542` → `89ad826`）
- **状态**：**已合龙出包，待 Judge 干净 Win11 一次性终验后合并 `master`**。
- **后端提交链（8 笔）**：
  - **R5-1 信任底座**：`adab542` `feat(r5-1-be): add schema v10 trust foundation, tamper-evident audit chain, MCP session isolation, and rejected proposal tombstones`；`751ac23` `feat(r5-1-be): add pure-Rust offline vector PDF emergency kit generator with ISO QR and reauth/masking gates`；`899efa5` `feat(r5-1-be): harden local cloud-drive sync against partial fragments and add vault_sync_dir_status`
  - **R5-2 Quick Access 与零暴露代登**：`a5b140b` `feat(r5-2-be): quick access window, zero-click browser bridge & agentic autofill`；`e141dd2` `fix(r5-2-be-fix): persistent connectNative port, TOTP autofill, HTTPS-only probe & schema v10 test parity`
  - **R5-3 Secretless Coding Shield**：`16f4aa5` `feat(r5-3-be): implement secretless coding shield, config takeover, and zero-disk DLP scan`；`eee3d28` `fix(r5-3): implement --inject-env, encrypted backups, honest grading & AGENTS.md IPC`
  - **R5-4 NHI 治理与 MCP 2026-07-28**：`dd9b520` `feat(r5-4-be): NHI governance ledger, dim7 audit, zero-downtime rotation, MCP 2026-07-28 & extension slimming`
- **前端提交链（4 笔）**：
  - **R5-1-UX**：`055cc41` `feat(r5-1-ux): wire offline PDF emergency kit, cloud folder sync, audit chain & cross-window theme sync`
  - **R5-2-UX**：`b163e09` `feat(r5-2-ux): add Quick Access floating window, browser extension setup card and Agentic Autofill approval banner`
  - **R5-3-UX**：`196b341` `feat(r5-3-ux): add AI coding shield, honest capability tiers, config takeover rollback & zero-disk DLP scan`
  - **R5-4-UX（全量前端封板）**：`30b5122` `feat(r5-4-ux): add NHI ledger, dim7 security audit, 3-step zero-downtime rotation & MCP 2026-07-28 governance`
- **出包修复提交（1 笔）**：`89ad826`（当前 HEAD，`feat/v6-1-fullstack-merge`，已推送 `origin/feat/v6-1-fullstack-merge`）`fix(v1.5-bundle): seal Win11 standalone bundle, cloud reparse allowlist, native-host routing & scoped coding-shield identity`
- **合入门禁实证**：`LATEST_SCHEMA_VERSION = 10`（`src-tauri/src/core/storage/migrations/0010_r5_trust_foundation.sql`：`audit_chain_events`、`rejected_proposal_tombstones`、`machine_identities`）；全量测试 **`656 passed / 0 failed / 1 ignored`**（既有性能基准 ignored）；全仓 `# ALLOW_V4_NET:` **`11/11`**；跟踪 `.exe` **`0`**；`vault_*` 实装 IPC 按 `src-tauri/src/lib.rs:953-1168` 的 `tauri::generate_handler!` 清单逐项实测 **`214`** 条（R5 新增 `35` 条，`214/214` 全部为 `vault_*`，非 `vault_` 前缀命令 `0`）。

### 4.2 v1.0 闸口 P0 收尾清单（已 100% 封板，保留追溯）
- [x] **`UX2026-ONBOARDING-LOOP-04`**：空库新手引导闭环（`StarterChecklist` + 防空库死循环，零 `localStorage`）→ `13caad6`、`362b2ad`。
- [x] **`PERF-P2-AI-TEST-ASYNC-01`**：`vault_ai_test_provider` 改为短持锁 + `spawn_blocking` 非阻塞探测 → `5623d14`。
- [x] **PC 生物识别实装**：消除 `DisabledNoDpapi` 降级桩，实装 Windows Hello（`UserConsentVerifier` + CNG/TPM KSP）与 `vault_verify_reauth` → `39ddb79`、`4c897ec`、`b73d701`；`DisabledNoDpapi` 仅在无硬件能力宿主机诚实降级。
- [x] **Win11 宿主机一次性真机 GUI 签收**：`L1–L8` + `ADV-01`–`ADV-10` + 托盘驻留 + Named Pipe MCP 实机联调 → 代码与自动化门禁已封板；真机一次性终验并入 v1.5 出包闸口，待 Judge 在干净 Win11 执行后合并 `master`。

### 4.3 演进波次状态（v1.5 已合龙 · Wave R6/R7 保持冻结预留）
- [x] **[DONE · 已合龙出包，待 Judge 干净 Win11 一次性终验后合并 master] Wave R5（v1.5 · PC 优先首枪）**：`Schema v10`（`audit_chain_events` 哈希链前置审计 + MCP 会话边界 `McpSessionBoundary` 强类型档案/项目作用域 + `rejected_proposal_tombstones` 被拒提案防回流 + `machine_identities` NHI 台账）+ PC 端 **Agentic Autofill** 零暴露浏览器代登（`vault.browser_autofill` + `page_probe` / `poll_autofill`）+ **Secretless Coding Shield**（`anchor-mcp-bridge --coding-guard` / `--inject-env` + 加密冷备份配置接管 + 零落盘 DLP）+ NHI 权限漂移体检第 7 维 / 原地零停机轮换 + MCP `2026-07-28` 安全治理（禁止上游令牌透传）；`ADV-11` / `ADV-12` / `ADV-14` 封板；`Schema v10`、`656 passed / 0 failed / 1 ignored`、`ALLOW_V4_NET 11/11`。
- [ ] **Wave R6（v2.0 · PC 端完整体 · 冻结预留未启动）**：`Schema v11–v12` + PC 端 **Agentic Spend Guard** 事前消费审批护栏 + 原生 **Passkey/WebAuthn + FIDO CXF v1.0** 无损迁库 + `vault.meta.json` v3（定长 4 槽 **Duress Vault** + **Hybrid PQC `x25519-mlkem768`**）+ **Travel Mode** + **Shamir M-of-N** / 家庭 `ShareGroupKey` 共享子库 / Dead Man's Switch + **SD-JWT VC / ISO mdoc** 选择性披露容器（`ADV-13` / `ADV-15` / `ADV-16`）。
- [ ] **Wave R7（v2.5 · 移动端合流 · 冻结预留未启动）**：收编独立轨道 `idea/gemini/anchor_vault_mobile/`（`M05 v4.0`），打通 `crates/anchor-mobile-ffi` Android 16 16KB 页对齐与 `<10MB` `AutofillService` / iOS AutoFill 真机验收，同步下放 R5–R6 能力。

### 4.4 v1.5 出包信息（Windows NSIS 正式安装包物理验真）

- **正式安装包**：`D:\.cargo-target\anchor-vault\release\bundle\nsis\Anchor Vault_1.5.0_x64-setup.exe`
- **大小 / SHA-256**：`11,514,560 B`（`10.98 MiB`）；`E579FFCDB933123F35A0A75EFB9B522B4D3C5D6F18FAAC8F576DE076215B59E9`
- **构建基线**：`feat/v6-1-fullstack-merge @ 89ad826`（含 `30b5122` 全量前端与 `89ad826` 发行修复）；`sidecar:sync` PASS（`mail-bridge.exe` `2,402,816 B`、`anchor-mcp-bridge.exe` `6,863,872 B`、四符号命中、`browser-bridge` 6 文件 `22,219 B < 30,720 B`）；`tauri build` exit 0，安装包版本 `1.5.0`，makensis 生成于 2026-12-17 09:16:58。
- **安装包内落位实测（7-Zip 解包）**：`anchor-vault.exe` `33,645,056 B`（FileVersion/ProductVersion `1.5.0`）、`mail-bridge.exe` `2,402,816 B`、`anchor-mcp-bridge.exe` `6,863,872 B`；`browser-bridge/` 6 个运行态文件（`manifest.json` / `popup.html` / `popup.js` / `src/background.js` / `src/content.js` / `src/protocol.js`）合计 `22,219 B`；`verify.mjs` / `.template` / `.gitkeep` 命中 `0`。
- **NSIS 卸载钩子**：生成的 `D:\.cargo-target\anchor-vault\release\nsis\x64\installer.nsi` 已 `!include` 主仓 `src-tauri\nsis\hooks.nsh` 并在卸载段 `!insertmacro NSIS_HOOK_POSTUNINSTALL`，`makensis` 成功（exit 0）；钩子仅清理 Chrome/Edge HKCU NativeMessagingHosts 与 native-host 本地清单，不触碰金库数据。
- **诚实边界**：已完成安装包解包与受控安装落盘实测；干净 Win11 宿主机完整 `L1–L8` GUI 真机验收留待 Judge，未执行前不宣称真机 PASS。
