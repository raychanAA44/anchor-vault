# Third-Party Notices（基线轨 Phase 1）

本项目以静态链接方式内置以下组件，运行期零网络请求：

| 组件 | 版本 | 许可证 | 用途 |
| :--- | :--- | :--- | :--- |
| SQLCipher | 4.20.0 | BSD-3-Clause | SQLCipher 加密数据库引擎 |
| SQLite | 3.54.1 | Public Domain | SQLCipher 上游 |
| OpenSSL（vendored libcrypto） | 4.0.3 | Apache-2.0 | SQLCipher 的静态密码学 provider |
| `rusqlite` | 0.43.x | MIT | 安全的 SQLCipher/SQLite Rust 封装（ADR-001 批准） |
| `libsqlite3-sys` | 0.40.x | MIT | SQLCipher C 源绑定与构建 |
| `sqlcipher-src` crate | 420.0.0 | MIT | 提供 SQLCipher C 源 |
| `argon2` / `chacha20poly1305` / `hkdf` / `sha2` | RustCrypto 系列 | MIT / Apache-2.0 | Argon2id、XChaCha20-Poly1305、HKDF、SHA-256 |
| `zstd` / `rmp-serde` / `zeroize` | crates.io | MIT / Apache-2.0 | 压缩、MessagePack、内存清零 |

SQLCipher 的完整许可证文本随 `sqlcipher-src` crate 分发（`LICENSE-sqlcipher`）。
