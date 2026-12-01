# Anchor Vault (mm)

> 纯离线优先个人多账号、身份资产、凭据管理、独立邮件收件与双向 AI 协同中枢  
> **v4.4 · 基线整备中 · 2026-12**

---

## 技术栈

| 层 | 技术 |
| :--- | :--- |
| 桌面壳 | Tauri 2.0 |
| 后端 | Rust Edition 2021 |
| 前端 | Svelte 5 (Runes) + TypeScript strict |
| 样式 | Tailwind CSS v4 + Bits UI |
| 本地存储与加密 | `SQLCipher (WAL)`（`rusqlite` `bundled-sqlcipher-vendored-openssl`，ADR-001）+ `Argon2id`/`HKDF`/`XChaCha20-Poly1305` + `SHA-256 + Zstd` 加密冷块 |

## 五大主视图 + 底部 IDE 控制台

- **五大主视图**：`总览` / `资产库` / `注册台` / `邮箱中枢` / `关联图谱`
- **底部可拖拽 IDE 控制台**（`⌘J` / `Ctrl+J`，默认 `196px`）：`指令台` / `本地工具` / `外部协议`

## 快速启动

```powershell
# 安装前端依赖
pnpm install

# 开发模式（如系统未默认注入 MSVC，见下方环境说明）
pnpm tauri dev

# 仅前端开发预览
pnpm dev

# Rust 类型检查与单测
cargo check --manifest-path src-tauri/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 前端类型检查与构建
pnpm exec svelte-check --tsconfig ./tsconfig.json
pnpm run build
```

## MSVC 环境说明

如本机 `cl.exe` 未在默认 `PATH` 中，可在 PowerShell 会话中注入：

```powershell
# 方式 A：手动注入（PowerShell 会话级）
$vs_base = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
$msvc_ver = "14.44.35207"
$sdk_ver  = "10.0.26100.0"
$env:PATH    = "$vs_base\VC\Tools\MSVC\$msvc_ver\bin\Hostx64\x64;" + $env:PATH
$env:INCLUDE = "$vs_base\VC\Tools\MSVC\$msvc_ver\include;C:\Program Files (x86)\Windows Kits\10\Include\$sdk_ver\ucrt;C:\Program Files (x86)\Windows Kits\10\Include\$sdk_ver\um;C:\Program Files (x86)\Windows Kits\10\Include\$sdk_ver\shared"
$env:LIB     = "$vs_base\VC\Tools\MSVC\$msvc_ver\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\$sdk_ver\ucrt\x64;C:\Program Files (x86)\Windows Kits\10\Lib\$sdk_ver\um\x64"

# 方式 B：cmd 环境
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
```

## 目录结构

```
moneymoney/
├── src/                         # Svelte 5 前端五视图、控制台与组件
│   ├── lib/
│   │   ├── components/          # 视图、控制台、冷启动、锁屏、浮层组件
│   │   ├── graph/               # 图谱模型、布局与四叉树索引
│   │   └── stores/              # Svelte 5 状态（Runes）
│   ├── App.svelte
│   ├── main.ts
│   └── app.css                  # v4.4 Design Tokens (@theme)
├── src-tauri/                   # Rust 后端与 Tauri 壳
│   ├── src/
│   │   ├── core/                # 实体契约、SQLCipher 迁移、密码学、冷块、指纹
│   │   ├── commands_ch02.rs     # CH-02 IPC Commands
│   │   ├── commands.rs          # 待整合退役的 V0.1 命令（Phase 1A 收口）
│   │   ├── ipc.rs               # 冻结的 IPC DTO 与错误码
│   │   └── runtime.rs           # 应用运行时与 SQLCipher 连接管理
│   ├── Cargo.toml
│   └── tauri.conf.json          # CSP connect-src 'none'
├── schemas/                     # JSON Schema 数据契约与测试夹具
│   ├── ch02/                    # CH-02 真相表 Schema 与 ADR-001 说明
│   ├── fixtures/                # 开发态示例夹具（release 禁编入）
│   └── graph.schema.json
├── tests/                       # Judge 端到端与验收测试目录
├── packages/                    # V0.8+ 桥接与离线扩展占位
│   ├── browser-bridge/
│   └── mobile-capsule-ui/
├── docs/                        # 交接与专项记录（如 HANDOFF_VISUAL_S4_S6.md）
└── tmp/                         # 临时产物与截图（gitignored）
```

## 规格真源（SSOT）

唯一权威产品/架构/UX 规格位于 `D:\Obsidian\程序开发\moneymoney\`，核心入口：`00_master_outline.md`（v4.4）。

## 开发红线速查

详见 [AGENTS.md](AGENTS.md) 与 [src/AGENTS.md](src/AGENTS.md)，核心四条：
1. CSP `connect-src 'none'`；主 `src-tauri` crate 禁引入 `reqwest`/`ureq`/`surf`/`hyper` client/`tokio-tungstenite`（Phase 2A 受控邮箱网络仅限独立审计 crate `mail-bridge`）。
2. 禁明文 SQLite 落盘；唯一允许 `rusqlite`（仅限 `bundled-sqlcipher-vendored-openssl`，ADR-001）+ SHA-256 加密冷块。
3. 前端 `src/**` 严禁 `fetch`/`XMLHttpRequest`/`WebSocket` 与 `localStorage` 存业务数据；严禁以未标注假数据冒充持久化。
4. AI/外部/导入写入必须进入 `staging_proposals`（`待审变更`），人工审核前禁止直写主库。
