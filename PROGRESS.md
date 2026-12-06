# PROGRESS · Anchor Vault (`mm`) 研发进度看板

> **SSOT**：`D:\Obsidian\程序开发\moneymoney\00_master_outline.md`（v4.4）  
> **归档说明**：原 V2.1 协作底座脚本与历史配置已完整归档于分支 `archive/v2.1-collab-hub`（`5624fa1`）。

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
  - **合并后全量门禁实证**：`mail-bridge` `43 passed; 0 failed; 0 ignored`；`cargo check --manifest-path src-tauri/Cargo.toml` 0 错 0 警；`anchor-vault --lib` `236 passed; 0 failed; 1 ignored`；`cargo tree -p anchor-vault -i openssl-sys` 仅经 `libsqlite3-sys -> rusqlite`；0 `reqwest`/`hyper`/`rustls`/`ureq`/`surf`/`tokio-tungstenite`；Release 双产物（`anchor-vault.exe` `23,619,584 B` / `mail-bridge.exe` `2,403,328 B`）均 `load_or_create_dev=0` / `vault.master=0`；`svelte-check` `0 errors and 0 warnings`、`vite build` 过；`src/**` 静态扫描 0 违规、`PY_COUNT=0`、`SECRET_OR_DB_COUNT=0`；Chrome Headless CDP `1600×1000` & `1280×800` × Dark/Light 五主视图 + SSH 工坊抽屉 + 邮件 5 通道抽屉 + 设置面板（28 项全检）`44/40/32/28px` 定高零偏移、`overflowX/Y=false`、`lowContrast=0`（最小 `4.94:1`）、`consoleErrors=0`、`pasteInputBypass` 通过。**待 PM 送审 `oc-sol6.2` 终审门禁。**
- [ ] **Phase 3–4（灾备同步与双向 MCP）**：24 词 BIP-39 复活、多端冲突 Diff、`<300KB` 离线 HTML、受限双向 MCP Server。
