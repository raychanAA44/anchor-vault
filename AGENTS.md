# Anchor Vault (mm) · 开发宪法（v7.4 · Schema v12 · `RD-20261224-02` SSOT）

> **致所有 Coding Agents**：编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。
> 唯一权威规格真源（SSOT）位于 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\`（研发总簿 `80-研发/README.md`，现行 `RD-20261224-02`），裁决优先级：`SPEC.md (v7.4)` $>$ `ARCHITECTURE.md (v2.4)` $>$ `M00 (v1.3)` / `M01 (v6.2.4)` / `M02 (v3.4)` / `M04 (v4.4)` / `M05 (v4.2.3)` / `M06 (v1.1.3)` $>$ `impl_contracts/`（严格 3/3 封顶：`M02 v1.6` / `M01 IPC v1.7` / `M03-M05 v1.4`）。

---

## 一、产品北极星（不可偏移）

**Anchor Vault** 是一款**纯离线优先（Zero Outbound by Default）**、面向个人与开发者的人机共治离线主权身份与凭据控制面。
技术栈：`Tauri 2.0 (Rust Edition 2021/2024)` + `Svelte 5 (Runes)` + `TypeScript Strict` + `Tailwind CSS v4` + `SQLCipher (WAL + FTS5, LATEST_SCHEMA_VERSION = 12)` + `SHA-256 内容寻址加密冷块（cold/）`。
主架构：顶栏单一档案作用域切换 + **4 主导航（`首页 / 资产[目录·账本·关联] / 注册 / 邮箱`）** + 全局 **`+ 速录`**（3 步无键盘录入）+ 一键锁定钮 + 底部非阻塞数字助手（`⌘J` / `Ctrl+J`，默认收起）；底层 `tauri::generate_handler!` 实装 **`234` 条 `vault_*` IPC 命令**（`src-tauri/src/lib.rs`，非 `vault_` 前缀 `0` 条；单源 TS `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` 门禁；已于 `WO-R6-01A` 清理 2 条孤儿 `vault_machine_identity_*`，并含 `WO-R6-03A` 新增 3 条 `vault_http_acl_*`）。

移动端：`apps/mobile/` 已收编至本仓（Svelte 5 + Vite 单仓前端，3+1 药丸底坞、`0 localStorage`、`@shared/*` 单源别名）；双端原生壳为 `apps/mobile/android-native/`（Android 16 Kotlin/JNI）与 `apps/mobile/ios-native/`（iOS Swift AutoFill 扩展），共享 C-ABI v2 单真源 `crates/anchor-mobile-ffi`（9 个导出符号，`av_mobile_ffi_version() == 2`），总览见 `apps/mobile/README.md`。

---

## 二、一票否决红线（Hard Vetoes）

### 2.1 安全、加密与网络红线
1. **严格默认零外连与 11/11 出网白名单守恒**：`tauri.conf.json` CSP 锁死 `default-src 'self'; connect-src 'none'`；前端 `src/**` 严禁 `fetch`、`XMLHttpRequest`、`WebSocket`、外链 CDN 字体及任何外链图片 URL（48 平台 `BrandLogo` 全部走本地内联矢量 SVG）。Rust 侧严禁引入 `reqwest`、`hyper`、`ureq`、`surf`、`tokio`；全仓受控出网精确守恒于 **`11/11` `# ALLOW_V4_NET:`**（`src-tauri/src/core/` 6 处：`ollama.rs`、`sync/webdav.rs`、`net_probe.rs`、`inward_search.rs`、`ai_provider/mod.rs`、`mcp_server/http_proxy.rs` + `crates/mail-bridge/src/` 5 处：`http.rs`、`imap_fetcher.rs`、`socks5.rs`），严禁私增出网点。
2. **SQLCipher 单真源 + 冷热物理隔离**：仅允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`，严禁明文 SQLite；Argon2id + HKDF 域隔离；核心文件为 `vault.envelope`、`vault.db`、`cold/`、`snapshots/`；高敏结构体派生 `ZeroizeOnDrop`；**严禁将 `password / cvv / totp_secret / backup_codes / recovery_key_single / payment_pin / essentials.secret_value_enc / 邮件正文与 OTP` 写入 FTS5**。
3. **锁外网络 I/O 与默认 Fail-Closed 铁律**：
   - **严禁在持有 `VaultRuntime::with_session` 互斥锁期间执行任何同步网络 I/O**（所有受控联网探测、WebDAV 同步、AI 连通测试必须采用「短持锁拍快照 → `spawn_blocking` 锁外 I/O → 核验 `session_epoch` 后短持锁提交」模式）；
   - **所有本地命名管道（`\\.\pipe\anchor-vault-mcp` / `\\.\pipe\anchor-vault-native`）、`PreToolUse` Hook（`--coding-guard`）与反 SSRF 校验默认 Fail-Closed**：畸形 JSON、未认证会话、非法路径或未知方法一律拒绝，绝不降级放行；
   - `--inject-env` 与 `exec.cli` 子进程必须执行环境变量洁净室（强制剥离 `ANCHOR_MCP_HANDSHAKE_TOKEN` / `ANCHOR_MCP_CLIENT_ID`）、Shell 解释器拦截、进程树级联强杀与 4 编码反回显清洗。
4. **Anti-InfoStealer 与零信任写入闸**：禁止读取第三方浏览器 `Cookies` 或调用 DPAPI 盗取凭据；外部 MCP、扫描器与批量导入统一落入 `staging_proposals` 经人工核准落盘；被拒提案写 `rejected_proposal_tombstones` 防回流；高敏变更与销毁严格走 `audit_chain_events` 哈希链「先落盘、后销毁」。
5. **全生命周期防泄密铁律**：
   - 所有锁定触发路径必须收口至唯一 `requestVaultLock()` 总线，同步清空全部敏感状态数组（含 `profiles / essentials / subscriptions / registrationTemplates`）、浮层、Toast 与 `clipboardLease`；
   - 冷启铸造返回 24 词后必须走 Step 1.5 抽查并立即清零内存；
   - 锁屏 HUD 按 `Esc` 先清密码再最小化，绝不绕过锁定；
   - 失焦/切后台激活零模糊纯色隐私幕布；窗口关闭拦截未保存脏态并在退出前强制清零剪贴板。

### 2.2 v6.1/v7.0 视觉气质、横切面纪律与反巨石铁律
1. **两级聚合类目 + 48 平台 2026 政策底座**：基础资料（4 项）与 6 大一级服务域（23 二级子类）严格隔离，动态消费 `platformRegistry.ts` 与 `platformPolicies.ts`（无密码/短信优先平台不强填假密码、Claude 拦截 VoIP、找回抽屉 5 态分流）。
2. **多态载体与四态生命周期**：物理翻转卡严格守界，普通账号用 `ServicePassCard`；严禁常驻虚线占位框与重黑框套重黑框；`0` 值区块静默隐藏。
3. **横切面开发硬纪律**：新增敏感数组必入 `doResetStore()`；新增模态/抽屉必入 `closeTopmost()` `Esc` 退栈；新增可编辑表单必挂 `registerDirtyGuard()`；新增密码/PIN 输入必联动 `maskingMode === 'full'`。
4. **能力守恒与性能净度**：单文件控体量必须通过模块化拆分实现（禁删功能换字节）；顶栏 `44px` / 次栏 `40px` / 行 `32px` / 底栏 `28px` `0px` 抖动；`0 transition: all`、`0 backdrop-blur`、`0 animate-pulse`、`0 Emoji`、`0 snake_case` UI 外泄。

### 2.3 移动端单仓与双端原生桥接（Wave R7 收编）
1. **单仓前端与单源别名**：`apps/mobile/` 消费 `@shared` / `@mobile` / `@anchor/shared-tokens` / `@anchor/shared-ui` 别名并复用 `src/lib/shared-ux`；根 `package.json` 提供 `mobile:dev`（Vite 端口 `4175`）/ `mobile:build` / `mobile:check`；3+1 药丸底坞（`此刻 / 卡包 / 收件` + `+` 速录）、0 `localStorage`、0 `fetch` / `XMLHttpRequest` / `WebSocket`、浏览器预览态不得冒充原生 PASS。
2. **双端原生壳（严格写域隔离）**：`apps/mobile/android-native/`（Android 16 API 36 Kotlin/JNI，`AnchorStrongBoxKeystore` 优先 StrongBox / TEE 降级、5 项最小权限、`scripts/verify-android-16kb.ps1` 校验 3/3 `PT_LOAD` `Align >= 0x4000` + 9/9 导出符号）与 `apps/mobile/ios-native/`（iOS Swift `ASCredentialProviderViewController` + `AnchorMobileCore` + `AnchorIosPlugin`；Keychain 仅 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + 可选 `.biometryCurrentSet`，零 iCloud Keychain 同步；App Group `group.local.anchorvault.shared` 原子读写 `autofill_index.enc`（硬限 `<= 10 MiB`）与 `vault_id.txt`；`< 10 MB` 扩展预算，零网络 / 零口令 KDF / 零本地 SQL 引擎）。跨端壳严禁互相改域。
3. **共享 C-ABI v2 单真源**：`crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` 精确 9 个导出符号（`av_mobile_ffi_version`、`av_autofill_derive_index_key`、`av_autofill_derive_index_key_salted`、`av_autofill_query_domain_json`、`av_delta_verify_envelope`、`av_shamir_split_json`、`av_shamir_recover_json`、`av_privacy_decode_sd_jwt_json`、`av_mobile_free_buffer`）；Swift / Kotlin 均不得复制 C 声明；所有 Rust 输出缓冲区必须 `defer` / `finally` 配对 `av_mobile_free_buffer` 原地零化释放；全仓 `# ALLOW_V4_NET:` 维持精确 `11/11`（移动端零新增出网）。
4. **诚实验证边界**：Windows 宿主仅能实跑 NDK r30 `clang -fsyntax-only -std=c99 -Wall -Wextra -Werror` 头文件校验与静态 / XML 检查；**Swift 编译、SwiftPM / Xcode 打包与 iOS 真机 Face ID / Keychain / App Group / AutoFill 运行一律 `UNVERIFIED on Windows host (macOS + Xcode Required)`**；Android Gradle / APK 与真机行为同样不得虚标 PASS。详见 `apps/mobile/README.md`、`apps/mobile/ios-native/README.md`。

---

## 三、提交前倒置自检清单（Judge Gate）

- [ ] **契约与范围锁**：数据结构与 `M02 实施契约 v1.6`（`LATEST_SCHEMA_VERSION = 12`，`0011_passkeys_and_http_acl.sql` + `0012_share_travel_spend_guard.sql` 已实装封板）、`M01 IPC 契约 v1.7`（`234` 条 `vault_*`、零孤儿、10 项 `IpcErrorCode`、单源 TS `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` 门禁）及 `M03–M05 契约 v1.4`（`11/11` `# ALLOW_V4_NET:`）100% 一致；冻结文件 `0 B` 改动。
- [ ] **R6 收口水位**：Coding Shield **163 条规则** + `.avignore` + `prompt-submit`；`exec.http` 三维 ACL + `http_acl_rules` 持久化（`ADV-20`）；`# ALLOW_V4_NET:` 精确守恒 **`11/11`**；`packages/browser-bridge` 双门禁体量红线 **`28,355 B / 28,494 B (MAX_TARGET, 余 139 B) / 30,720 B`**（`verify.mjs` 0 violations）。
- [ ] **安全与全生命周期**：正面 16 位明文卡号为 `0`；全站唯一 `clipboardLease`；`L1–L8` 与 `ADV-01`–`ADV-20` 对应门禁通过；全新安装数据目录默认落 `LocalAppData`（向下兼容 Roaming 存量库）。
- [ ] **构建与静检**：`pnpm run check`（`0 errors and 0 warnings`）、`pnpm run build`、`cargo check && cargo test --workspace` 全绿；静态扫描 `0` 红线命中；未在宿主机实测项诚实标 `UNVERIFIED / LOCAL ONLY`。
- [ ] **移动端 Wave R7 收口**：`pnpm run mobile:check` / `pnpm run mobile:build`（如宿主具备 Node 工具链）；Android 16KB 门禁 `pwsh -File scripts/verify-android-16kb.ps1`（3/3 `PT_LOAD` `Align >= 0x4000` + 9/9 导出符号）；iOS 桥接头 `clang -fsyntax-only -std=c99 -Wall -Wextra -Werror`（`EXIT=0`）、`AnchorNativeCrypto.swift` 9/9 符号绑定 + `av_mobile_free_buffer` 配对、零网络 / 零口令 KDF / 零 SQL 引擎、`Info.plist` / entitlements XML 合法；`# ALLOW_V4_NET:` 维持 `11/11`；Swift 编译与 iOS 真机行为标 `UNVERIFIED on Windows host (macOS + Xcode Required)`。

---

## 四、IDE MCP 施工约定（2026-12-18 · 两项目共用单 IDE）

> 本仓（Moneymoney / `idea\moneymoney`）与 OCA 仓（`项目开发`）**同开在一个 RustRover**，共用单一 IDE MCP 端点 `http://127.0.0.1:64522/sse`。桌面端 OC 服务本仓、CLI 端服务 OCA 仓，两路并行施工。为避免串项目，硬性约定：

1. **每次调用 IDE MCP 工具必带 `projectPath`**，值固定为 `D:\租界\一号大楼\idea\moneymoney`（含 `build_project` / `search_symbol` / `get_file_problems` / `rename_refactoring` 等所有带该参数的工具）。**严禁省略**——省略会让 IDE 选错项目，编错代码或查错索引。
2. **只在本仓目录内写文件**。两路文件目录不同，文件层面不冲突；但 IDE 索引/构建队列共享，见第 3 条。
3. **构建错峰**：触发 `build_project` / `cargo build` 前，先确认 IDE 无其他 build 在跑（另一路 OCA 可能正在构建）。不要两路同时 build——共享构建队列会排队或串结果。错开即可，无需停对方。
4. **端口动态**：IDE MCP 端口由 RustRover 动态分配（2026-12-18 实测 64522/sse），重启可能变。若连接失败，重取端点（找 rustrover 进程 64xxx 监听端口，curl `/sse` 返回 200 且带 `event: endpoint` 者）。
5. **IDE 必须开着**：MCP 是 IDE 进程内服务，RustRover 关闭即 `ConnectionRefused`。施工前确认 IDE 已打开本仓目录。
