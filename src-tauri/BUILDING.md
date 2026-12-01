# 构建前置条件（Windows / MSVC）

本项目使用 `rusqlite` 的 `bundled-sqlcipher-vendored-openssl`（ADR-001），
会从源码静态编译 SQLCipher 4.20.0 + OpenSSL 4.0.3。

## 1. 必需工具链

| 工具 | 要求 | 本机实测 |
| :--- | :--- | :--- |
| Rust | stable MSVC，≥ 1.89（rusqlite 0.43 要求） | 1.100.0 |
| MSVC Build Tools | 含 C++ 工具集与 `nmake.exe` | VS 2022 BuildTools / 14.44.35207 |
| Perl | **Strawberry Perl**（OpenSSL `Configure` 需要完整核心模块） | 5.42.3 |
| Cargo target 目录 | **必须是纯 ASCII 路径**（OpenSSL 的 Perl 构建脚本无法处理中文路径） | 见下 |

> Git for Windows 自带的 Cygwin Perl 缺少 `Locale::Maketext::Simple` 等模块，
> 不能用于 OpenSSL 构建。请安装 Strawberry Perl，并确保 `PERL` 指向它：
>
> ```powershell
> winget install --id StrawberryPerl.StrawberryPerl
> [Environment]::SetEnvironmentVariable('PERL', 'C:\Strawberry\perl\bin\perl.exe', 'User')
> ```
>
> 当前本机已安装 Strawberry Perl 并设置 `PERL`。

## 2. 中文仓库路径的处理

仓库位于 `D:\租界\一号大楼\...` 时，OpenSSL 的 `Configure` 会因非 ASCII 路径失败。
因此构建产物固定到 **D 盘 ASCII 路径**：

```text
D:\.cargo-target\anchor-vault
```

该路径已写入 `src-tauri/.cargo/config.toml` 的 `[build] target-dir`，并同步设置用户环境变量
`CARGO_TARGET_DIR`，确保从项目目录或新终端构建都不会再写入 C:。

该设置只影响构建产物位置，不影响源码或应用数据目录。若把仓库移动到纯 ASCII
路径（例如 `D:\work\moneymoney`），可直接使用项目内默认的 `src-tauri/target/`。

## 3. 常用命令

```powershell
cd src-tauri
cargo check
cargo build
cargo test
```

`src-tauri/.cargo/config.toml` 已固定：

- `[build] target-dir = "D:/.cargo-target/anchor-vault"`：D 盘 ASCII 构建目录，避开 C:；
- `RUST_TEST_THREADS=1`：避免既有 10ms 墙钟性能断言在并行调度下误报；
- `/IGNORE:4099`：忽略 OpenSSL 静态库缺少 PDB 的无害链接告警。
