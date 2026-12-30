# Anchor Vault (mm) · 开发宪法（v7.7 · v2.6.0 · Schema v12 · `RD-20261229-01` SSOT）

> **致所有 Coding Agents**：编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。
> 唯一权威规格真源（SSOT）位于 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\`（研发总簿 `80-研发/README.md`，现行 **`RD-20261229-01` / `RD08`**），裁决优先级：`SPEC.md (v7.7)` $>$ `ARCHITECTURE.md (v2.7)` $>$ `M00 (v1.3+)` / `M01 (v6.2.7)` / `M02 (v3.5)` / `M04 (v4.5)` / `M05 (v4.3.2)` / `M06 (v1.1.4)` $>$ `impl_contracts/`（严格 3/3 封顶：`M02 v1.7` / `M01 IPC v1.9` / `M03-M05 v1.5`，与本仓 `docs/impl_contracts/` 100% 逐字节镜像一致）。

---

## 一、产品北极星与实装拓扑（`v2.6.0` · `206e2e2`）

**Anchor Vault** 是一款**纯离线优先（Zero Outbound by Default）**、面向个人与开发者的人机共治离线主权身份与凭据控制面。
- **技术栈与 5 成员 Rust Workspace**：`Tauri 2.0 (Rust)` + `Svelte 5 (Runes)` + `TypeScript Strict` + `Tailwind CSS v4`（`Bits UI` 已物理退役）+ `SQLCipher 4 (WAL + FTS5, LATEST_SCHEMA_VERSION = 12 + _meta('iso4217_jpy_minor_v1'))` + `SHA-256 内容寻址加密冷块（cold/）`。Workspace 5 成员：`src-tauri`（`anchor-vault 2.6.0`）+ `crates/anchor-shield-core`（纯 Rust 零 Tauri/SQLCipher 共享核）+ `crates/anchor-mcp-bridge`（独立超轻侧车 `917,504 B` / 7 标志）+ `crates/mail-bridge`（独立邮件侧车 `2,394,624 B`）+ `crates/anchor-mobile-ffi`（C-ABI v2 `9/9` 导出符号）。
- **桌面架构与 IPC**：顶栏单一档案作用域切换 + **4 主导航（`首页 / 资产[目录·账本·关联] / 注册 / 邮箱`）** + 全局 **`+ 速录`** + `⌘K`（单次 IPC）+ 一键锁定钮 + 底部非阻塞数字助手（`⌘J`，默认收起）；底层 `tauri::generate_handler!` 实装 **`239/239` 条 `vault_*` IPC 命令**（`src-tauri/src/lib.rs`，非 `vault_` 前缀 `0` 条；单源 TS `src/lib/generated/ipcTypes.ts` `99,622 B / 3,987 行` + `ipc_typegen_drift` 门禁；含首个 `tauri::ipc::Response` 零 Base64 二进制返回 `vault_privacy_apply_watermark_bin` 与 12 币种核销/离线对账单解析/Win32 Auto-Type）。
- **移动端**：`apps/mobile/` 已收编至本仓（Svelte 5 + Vite 单仓前端，3+1 药丸底坞、`0 localStorage`、`@shared/*` 单源别名、`verify-mobile-ux.mjs` 64 档 PASS）；双端原生壳为 `apps/mobile/android-native/`（Android 16 API 36 纯 Framework Kotlin/JNI，`android.useAndroidX=false`，Release APK `5,143,079 B`，`ps16k :autofill 7,228 KB < 10 MiB`，12 组 JVM）与 `apps/mobile/ios-native/`（iOS Swift AutoFill 壳），总览见 `apps/mobile/README.md`。

---

## 二、一票否决红线（Hard Vetoes）

### 2.1 安全、加密与网络红线
1. **严格默认零外连与 `11/11` 出网白名单守恒**：`tauri.conf.json` CSP 锁死 `default-src 'self'; connect-src 'none'`；前端 `src/**` 与 `apps/mobile/src/**` 严禁 `fetch`、`XMLHttpRequest`、`WebSocket`、外链 CDN 字体及任何外链图片 URL。Rust 侧严禁引入 `reqwest`、`hyper`、`ureq`、`surf`、`tokio`；全仓受控出网精确守恒 **`11/11` `# ALLOW_V4_NET:`**（`src-tauri/src/core/` 6 处 + `crates/mail-bridge/src/` 5 处）。
2. **SQLCipher 单真源 + 冷热物理隔离**：仅允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`，严禁明文 SQLite；`v6.rs` 与 `essentials.secret_value_enc` 高敏密料强制落 `.avcb` 冷块并入 `collect_live_cold_blob_ids()` GC 根集；高敏结构体派生 `ZeroizeOnDrop` 并配 `ZeroizingAllocator`；**严禁将密料与邮件正文/OTP 写入 FTS5**；`audit_chain_events` 具备同库 `_meta` 尾锚防截断。
3. **锁外网络 I/O 与默认 Fail-Closed 铁律**：
   - **严禁在持有 `VaultRuntime::with_session` 互斥锁期间执行任何同步网络 I/O**（短持锁拍快照 → `spawn_blocking` 锁外 I/O → 核验 `session_epoch` 后短持锁提交）；
   - **所有本地命名管道、`PreToolUse`/`PostToolUse` Hook（`--coding-guard`）、Git `pre-commit` 前置围栏、Windows 尾点/NTFS ADS 壳层校验与反 SSRF 默认 Fail-Closed**；
   - `--inject-env`、`--seal-from-command` 与 `exec.cli` 强制环境变量洁净室、Shell 解释器与尾点阻断、Windows Job Object 级联强杀与 4 编码反回显清洗。
4. **Anti-InfoStealer 与零信任写入闸**：禁读第三方浏览器 `Cookies` 或调用 DPAPI 盗取凭据；外部 MCP、扫描器、`from_command` 盲封与批量导入统一落入 `staging_proposals` 经人工核准落盘；被拒提案写 `rejected_proposal_tombstones` 防回流；Travel Mode 激活前强制校验真实快照或 `_meta.last_avbackup_sha256` 备选锚点。
5. **全生命周期防泄密铁律**：
   - 所有锁定路径收口至唯一 `requestVaultLock()` 总线（含锁屏会话隔离 WebView2 销毁重建、清空敏感状态数组与唯一 `clipboardLease`）；
   - `ColdStart.svelte` 冷启铸造强制完成离线抄写确认与 3 词全对抽查并原地清零数组；
   - 锁屏 HUD 按 `Esc` 先清密码再最小化；失焦激活零模糊纯色隐私幕布；全站敏感复制唯一经 Rust `vault_private_copy`。

### 2.2 视觉气质、横切面纪律与反巨石铁律
1. **48 平台 2026 政策 + 12 币种动态底座**：动态消费 `platformRegistry.ts`、`platformPolicies.ts` 与 `SUPPORTED_CURRENCIES`（ISO-4217 最小单位步进，严禁硬编码或回退 `"0000"` 假默认值）。
2. **横切面开发硬纪律**：新增敏感数组必入 `doResetStore()`；新增模态/抽屉必入 `OverlayCoordinator` 与 `closeTopmost()` `Esc` 退栈；新增可编辑表单必挂 `registerDirtyGuard()`；新增密码/PIN/密文入口必联动 `maskingMode === 'full'` 纯圆点屏蔽。
3. **能力守恒与受护体量帽**：`ViewVault.svelte <= 59,392 B`、`IdeConsole.svelte <= 68,000 B`、`CodingShieldPanel.svelte <= 45,000 B`、`ViewRegister.svelte <= 22,528 B`（移动端 `MobileRegisterSheet <= 14,000 B`、`AccountDetailSheet <= 18,000 B`、`MobileOverlays <= 8,000 B`）；`0 transition: all`、`0 backdrop-blur`（桌面）、`0 animate-pulse`、`0 Emoji`、`0 Unicode ✓`、`0 {@html`、`0 var(--muted)`。

### 2.3 移动端单仓与双端原生桥接
1. **单仓前端与单源别名**：`apps/mobile/` 消费 `@shared` / `@mobile` / `@anchor/shared-tokens` / `@anchor/shared-ui`；根 `package.json` 提供 `mobile:dev` / `mobile:build` / `mobile:check` / `ux:check:mobile`；严禁 `localStorage` / `fetch` / 浏览器预览冒充原生 PASS。
2. **共享 C-ABI v2 单真源与诚实边界**：`crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` 精确 9 符号，所有输出缓冲配对 `av_mobile_free_buffer`；Android 维持 `android.useAndroidX=false` 纯 Framework（12 组 JVM + `ps16k :autofill 7,228 KB < 10 MiB` + Release APK `5,143,079 B` 已验绿，物理 ARM64 16 KB 真机与 `StrongBox` 仍标 `UNVERIFIED`）；iOS Swift 编译与真机维持 `UNVERIFIED on Windows host (macOS + Xcode Required)`。

---

## 三、提交前倒置自检清单（Judge Gate）

- [ ] **契约与版本锁**：与 `M02 v1.7`（`Schema v12` + `_meta('iso4217_jpy_minor_v1')`）、`M01 IPC v1.9`（**`239/239`** 条 `vault_*`、单源 `ipcTypes.ts` + `ipc_typegen_drift`）及 `M03–M05 v1.5`（`11/11` `# ALLOW_V4_NET:`）100% 一致；四端版本齐平 **`2.6.0`**。
- [ ] **全量防漂移与双端 UX 门禁**：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-ssot-parity.ps1` **`10/10` PASS**（含仓内活跃文控防漂移、`browser-bridge 28,235 B / 28,494 B (余 259 B) / 30,720 B` 与零孤立锁档）；`pnpm run ux:check:desktop`（`148` 档 PASS）与 `pnpm run ux:check:mobile`（`64` 档 PASS）。
- [ ] **构建与全量回归**：`pnpm run check` / `build`、`pnpm run mobile:check` / `mobile:build`（双端 `0 errors and 0 warnings`）；`cargo check --workspace --all-targets --locked` 与 `cargo test --workspace --locked` 全绿（基线 **`897 passed / 0 failed / 2 ignored`**）；未在真机实测项诚实标 `UNVERIFIED / LOCAL ONLY`。

---

## 四、IDE MCP 施工约定（两项目共用单 IDE）

> 本仓（`idea\moneymoney`）与 OCA 仓（`项目开发`）同开在一个 RustRover，共用单一 IDE MCP 端点。

1. **每次调用 IDE MCP 工具必带 `projectPath = D:\租界\一号大楼\idea\moneymoney`**，严禁省略。
2. **只在本仓目录内写文件**，触发 `build_project` / `cargo build` 前与 OCA 错峰构建。
3. 严禁直改 `master`，一切切片须经 `.worktrees/<slice>` 隔离验绿后 `--no-ff` 合流。
