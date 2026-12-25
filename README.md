# Anchor Vault (`mm`)

> 纯离线优先（Zero Outbound by Default）、人机共治的离线主权数字身份与凭据控制面
> **现行架构**：`SPEC v7.4` · `Schema v12` · `234/234` `vault_*` IPC · `# ALLOW_V4_NET: 11/11` · `v2.5.0 GA` 五步止血收口期（`RD-20261224-02`）

---

## 技术栈与 Monorepo 拓扑

| 层级 | 路径 / 技术栈 |
| :--- | :--- |
| **桌面壳与内核** | `src-tauri/` — Tauri 2.0 + Rust Workspace（`SQLCipher 4 WAL + FTS5`, `Schema v12`, Argon2id / HKDF / XChaCha20-Poly1305 `.avcb` 加密冷块） |
| **桌面端前端** | `src/` — Svelte 5 (Runes) + TypeScript Strict + Tailwind CSS v4（4 主导航：`首页 / 资产[目录·账本·关联] / 注册 / 邮箱` + 全局 `+ 速录` + `⌘K` + 底部非阻塞数字助手 `⌘J`） |
| **独立受控邮件侧车** | `crates/mail-bridge/` — 隔离出网白名单（5/11 `# ALLOW_V4_NET:`） |
| **移动端单仓与原生壳** | `apps/mobile/`（Svelte 5 + Vite，3+1 药丸底坞）· `apps/mobile/android-native/`（Android 16 API 36 纯 Framework Kotlin/JNI，`16 KB` 页对齐）· `apps/mobile/ios-native/`（Swift 桥接壳）· `crates/anchor-mobile-ffi/`（C-ABI v2 `9/9` 导出符号） |
| **浏览器伴生扩展** | `packages/browser-bridge/` — 极简可审计原生消息扩展（`28,355 B / 28,494 B (MAX_TARGET) / 30,720 B`，`ADV-20`） |

## 常用开发与门禁命令

```powershell
# 安装前端依赖（唯一 JS 锁档：pnpm-lock.yaml）
pnpm install

# 双端前端类型检查与构建（须 0 errors and 0 warnings）
pnpm run check
pnpm run build
pnpm run mobile:check
pnpm run mobile:build

# Rust Workspace 编译检查、单源 IPC 漂移核验与伴生扩展预算门禁
cargo check --workspace --all-targets -j 4
pwsh -File scripts/gen-ipc-types.ps1 -Check
node packages/browser-bridge/scripts/verify.mjs

# 桌面端开发预览 / Tauri 运行
pnpm dev
pnpm tauri dev
```

## 唯一规格真源（SSOT）与开发宪法

- **仓库级开发宪法**：[AGENTS.md](AGENTS.md) · [src/AGENTS.md](src/AGENTS.md) · [CLAUDE.md](CLAUDE.md) · [SECURITY.md](SECURITY.md)
- **移动端总览**：[apps/mobile/README.md](apps/mobile/README.md)
- **仓内实施契约镜像（严格 3/3 封顶）**：`docs/impl_contracts/`（与 Obsidian 唯一真源同步对齐）
- **外部唯一权威真源（SSOT）**：`D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md`（`v7.4`）与研发修订总簿 `D:\Obsidian\程序开发\moneymoney\80-研发\README.md`（`RD-20261224-02`）

## 核心硬红线速查

1. **零外连与 `11/11` 出网守恒**：CSP `connect-src 'none'`；全仓禁引入 `reqwest`/`hyper`/`ureq`/`surf`/`tokio`；前端 `src/**` 与 `apps/mobile/src/**` 零 `fetch`/`WebSocket`/`localStorage`。
2. **冷热分离与零明文索引**：唯一允许 `rusqlite (bundled-sqlcipher-vendored-openssl)`；高敏密料强制走 `.avcb` 冷块，严禁写入 FTS5 索引或明文落热表。
3. **锁外网络 I/O 与 Fail-Closed**：禁在 `VaultRuntime::with_session` 持锁期间执行同步网络 I/O；管道、Hook、反 SSRF 与锁屏门控默认 Fail-Closed。
4. **隔离施工纪律**：严禁直接在 `master` 改码，所有切片经 `.worktrees/<slice>` 验绿并过独立只读 `judge` 后 `--no-ff` 合流。
