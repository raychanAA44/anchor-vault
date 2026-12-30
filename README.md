# Anchor Vault (`mm`)

> 纯离线优先（Zero Outbound by Default）、人机共治的离线主权数字身份与凭据控制面
> **现行版本与架构**：`v2.6.0` · `SPEC v7.7` · `Schema v12` · **`239/239`** `vault_*` IPC · `# ALLOW_V4_NET: 11/11` · `RD-20261229-01`（`RD08`）

---

## 技术栈与 Monorepo 拓扑（5 成员 Rust Workspace）

| 层级 | 路径 / 技术栈 |
| :--- | :--- |
| **桌面壳与主内核** | `src-tauri/`（`anchor-vault 2.6.0`）— Tauri 2.0 + Rust（`SQLCipher 4 WAL + FTS5`, `Schema v12` + `_meta('iso4217_jpy_minor_v1')`, Argon2id / HKDF / XChaCha20-Poly1305 `.avcb` 加密冷块） |
| **桌面端前端** | `src/` — Svelte 5 (Runes) + TypeScript Strict + Tailwind CSS v4（4 主导航：`首页 / 资产[目录·账本·关联] / 注册 / 邮箱` + 全局 `+ 速录` + `⌘K` + 底部非阻塞数字助手 `⌘J`） |
| **纯 Rust 共享边防核** | `crates/anchor-shield-core/` — 零 Tauri / 零 SQLCipher / 零网络依赖的共享 Coding Shield 规则、洁净室与 Git 钩子引擎 |
| **独立超轻 MCP 侧车** | `crates/anchor-mcp-bridge/` — 独立编译侧车（Release `917,504 B` / `0.875 MiB`，7 项 CLI 标志，10 工具 Coding Shield + Git `pre-commit` Fail-Closed + `from_command` 盲封） |
| **独立受控邮件侧车** | `crates/mail-bridge/` — 隔离出网白名单（5/11 `# ALLOW_V4_NET:`，`2,394,624 B`） |
| **移动端单仓与原生壳** | `apps/mobile/`（Svelte 5 + Vite，3+1 药丸底坞）· `apps/mobile/android-native/`（Android 16 API 36 纯 Framework Kotlin/JNI，`16 KB` 页对齐，`useAndroidX=false`）· `apps/mobile/ios-native/`（Swift 桥接壳）· `crates/anchor-mobile-ffi/`（C-ABI v2 `9/9` 导出符号） |
| **浏览器伴生扩展** | `packages/browser-bridge/` — 极简可审计原生消息扩展（`28,235 B / 28,494 B (MAX_TARGET, 余 259 B) / 30,720 B`，`v2.6.0`，`ADV-20`） |

## 常用开发与门禁命令

```powershell
# 安装前端依赖（唯一 JS 锁档：pnpm-lock.yaml）
pnpm install

# 双端前端类型检查、静态 UX 红线门禁与生产构建（须 0 errors and 0 warnings）
pnpm run check
pnpm run build
pnpm run mobile:check
pnpm run mobile:build
pnpm run ux:check:desktop
pnpm run ux:check:mobile

# 全量 SSOT 防漂移门禁（10/10）、单源 IPC 核验与 Rust Workspace 全量测试
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-ssot-parity.ps1
pwsh -File scripts/gen-ipc-types.ps1 -Check
cargo check --workspace --all-targets --locked
cargo test --workspace --locked

# 桌面端开发预览 / Tauri 运行
pnpm dev
pnpm tauri dev
```

## 唯一规格真源（SSOT）与开发宪法

- **仓库级开发宪法**：[AGENTS.md](AGENTS.md) · [src/AGENTS.md](src/AGENTS.md) · [CLAUDE.md](CLAUDE.md) · [SECURITY.md](SECURITY.md)
- **构建与开源合规**：[src-tauri/BUILDING.md](src-tauri/BUILDING.md) · [src-tauri/THIRD_PARTY_NOTICES.md](src-tauri/THIRD_PARTY_NOTICES.md)
- **移动端总览**：[apps/mobile/README.md](apps/mobile/README.md) · [apps/mobile/android-native/README.md](apps/mobile/android-native/README.md) · [apps/mobile/ios-native/README.md](apps/mobile/ios-native/README.md)
- **仓内实施契约镜像（严格 3/3 封顶）**：`docs/impl_contracts/`（与 Obsidian 唯一真源 100% SHA-256 逐字节一致）
- **外部唯一权威真源（SSOT）**：`D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md`（`v7.7`）与研发修订总簿 `D:\Obsidian\程序开发\moneymoney\80-研发\README.md`（现行 `RD-20261229-01` / `RD08`）

## 核心硬红线速查

1. **零外连与 `11/11` 出网守恒**：CSP `connect-src 'none'`；全仓禁引入 `reqwest`/`hyper`/`ureq`/`surf`/`tokio`；前端 `src/**` 与 `apps/mobile/src/**` 零 `fetch`/`WebSocket`/`localStorage`/`{@html`。
2. **冷热分离与零明文索引**：唯一允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`；`v6.rs` 与 `essentials` 高敏密料强制走 `.avcb` 冷块，严禁写入 FTS5 索引。
3. **锁外网络 I/O 与 Fail-Closed**：禁在 `VaultRuntime::with_session` 持锁期间执行同步网络 I/O；管道、Hook、Git `pre-commit`、尾点壳层、反 SSRF 与锁屏门控默认 Fail-Closed。
4. **隔离施工纪律**：严禁直接在 `master` 改码，所有切片经 `.worktrees/<slice>` 验绿并过独立只读复核后 `--no-ff` 合流。
