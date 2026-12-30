# Third-Party Notices（Anchor Vault v2.6.0 · 2026-12-29）

本项目以静态链接或纯源码嵌入方式内置以下核心开源组件，默认运行期零外部网络请求（受控出网严格限于 `# ALLOW_V4_NET:` `11/11` 白名单）：

| 组件 | 版本 / 系列 | 许可证 | 用途 |
| :--- | :--- | :--- | :--- |
| SQLCipher | 4.20.0 | BSD-3-Clause | SQLCipher 4 静态加密关系数据库引擎 |
| SQLite | 3.54.1 | Public Domain | SQLCipher 上游数据库引擎 |
| OpenSSL（vendored `libcrypto`） | 4.0.3 | Apache-2.0 | SQLCipher 静态密码学 Provider |
| `rusqlite` / `libsqlite3-sys` / `sqlcipher-src` | 0.43.x / 0.40.x / 420.0.0 | MIT | SQLCipher Rust 封装与 C 源构建（ADR-001 批准） |
| `tauri` / `tauri-build` | 2.x | MIT / Apache-2.0 | 桌面跨平台应用壳与安全 IPC 桥接 |
| `argon2` / `chacha20poly1305` / `hkdf` / `sha2` / `hmac` | RustCrypto | MIT / Apache-2.0 | Argon2id、XChaCha20-Poly1305、HKDF、SHA-256、HMAC |
| `ed25519-dalek` / `p256` / `pkcs8` / `rsa` / `ssh-key` | RustCrypto / dalek | MIT / Apache-2.0 | Passkey（ES256/EdDSA）、FIDO CXF 与无盘 SSH 工坊 |
| `scrypt` / `chacha20` / `salsa20` / `getrandom` / `rand_core` | RustCrypto | MIT / Apache-2.0 | 离线 HTML 胶囊与 KeePass `.kdbx` 3.1/4.x 离线解析 |
| `zstd` / `zip` / `flate2` / `zeroize` / `base64` | crates.io | MIT / Apache-2.0 | 冷块压缩、`.avbackup` 归档、内存原地清零与编解码 |
| `mail-parser` / `ammonia` / `html5ever` | crates.io | MIT / Apache-2.0 | 离线 `.eml` 解析与 HTML5 白名单零追踪清洗 |
| `calamine` / `csv` / `quick-xml` / `serde` / `serde_json` | crates.io | MIT / Apache-2.0 | 离线表格、CSV、OFX/XML 与结构化序列化 |
| `png` | 0.18.x | MIT / Apache-2.0 | 零字库税 PNG 离线浮水印编解码（配合 Windows WIC/GDI） |
| `windows` / `windows-sys` / `windows-future` | Microsoft | MIT / Apache-2.0 | Win32 安全、剪贴板、命名管道、Auto-Type 与系统原生接口 |

SQLCipher 的完整许可证文本随 `sqlcipher-src` crate 分发（`LICENSE-sqlcipher`）；全部直接与传递依赖版本锁定于仓库根目录唯一 `Cargo.lock` 与 `pnpm-lock.yaml`。
