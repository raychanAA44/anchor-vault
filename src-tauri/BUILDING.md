# 构建前置条件与 5 成员 Workspace 指引（Windows / MSVC · v2.6.0）

本项目使用 `rusqlite` 的 `bundled-sqlcipher-vendored-openssl`（ADR-001），会从源码静态编译 SQLCipher 4.20.0 + OpenSSL 4.0.3；自 `v2.6.0` 起为 **5 成员 Rust Workspace**（`src-tauri`、`crates/anchor-shield-core`、`crates/anchor-mcp-bridge`、`crates/mail-bridge`、`crates/anchor-mobile-ffi`），前端唯一包管理器为 **`pnpm`**（唯一 JS 锁档 `pnpm-lock.yaml`，禁止生成 `package-lock.json` 或 `src-tauri/Cargo.lock`）。

## 1. 必需工具链

| 工具 | 要求 | 本机实测 |
| :--- | :--- | :--- |
| Rust | stable MSVC，≥ 1.89（`rusqlite 0.43` 要求） | 1.100.0 |
| MSVC Build Tools | 含 C++ 工具集与 `nmake.exe` | VS 2022 BuildTools / 14.44.35207 |
| Perl | **Strawberry Perl**（OpenSSL `Configure` 需要完整核心模块） | 5.42.3 |
| Node.js / pnpm / Python | Node 22+ · pnpm 10+ · Python 3.12+（IPC 生成与门禁） | Node 24 / pnpm 11 / Py 3.12 |
| Cargo target 目录 | **必须是纯 ASCII 路径**（OpenSSL 的 Perl 构建脚本无法处理中文路径） | `D:\.cargo-target\anchor-vault` |

> Git for Windows 自带的 Cygwin Perl 缺少 `Locale::Maketext::Simple` 等模块，不能用于 OpenSSL 构建。请安装 Strawberry Perl 并设置 `PERL=C:\Strawberry\perl\bin\perl.exe`。

## 2. 中文仓库路径与防污染红线

- 仓库位于含中文路径时，**严禁在隔离 worktree 提交指向本机盘符的 `.cargo/config.toml` 或 `src-tauri/.cargo/config.toml`**；统一通过环境变量注入：
  - `CARGO_TARGET_DIR=D:\.cargo-target\anchor-vault`（避开 C 盘并复用水冷热缓存）
  - `CARGO_PROFILE_DEV_DEBUG=0`（显著加速 Windows 开发编译与链接）
  - `TEMP=E:\AppData\Local\Temp\anchor-<slice>`（标准命名，规避非标 `E:\.tmp` 误伤 `mail::bridge::tests`）
- 链接器参数 `/IGNORE:4099` 用于忽略 OpenSSL 静态库缺少 PDB 的无害告警；CI（`ubuntu-latest` / `windows-latest`）自动覆写 `CARGO_TARGET_DIR=${{ github.workspace }}/target`。

## 3. 常用 Workspace、侧车同步与门禁命令（仓库根目录执行）

```powershell
# 1. 同步两枚被 gitignore 的 Release 侧车（anchor-mcp-bridge 917 KB + mail-bridge 2.39 MB）
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/sync-sidecars.ps1

# 2. 全工作区 Rust 检查与测试（5 成员，基线 897 passed / 0 failed / 2 ignored）
cargo check --workspace --all-targets --locked
cargo test --workspace --locked

# 3. 双端前端检查、静态 UX 红线与 10/10 SSOT 防漂移门禁
pnpm install --frozen-lockfile
pnpm run check
pnpm run mobile:check
pnpm run ux:check:desktop
pnpm run ux:check:mobile
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-ssot-parity.ps1
```
