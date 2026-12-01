# 基线轨 Phase 1 交付报告（Rust / 数据契约）

日期：2026-11-30  
范围：`schemas/**`、`src-tauri/**`、`Cargo.toml`；未触碰 `src/**`（Kiro 视觉轨）。

---

## 1. 架构例外 ADR-001（已批准）

| 项目 | 内容 |
| :--- | :--- |
| 日期 | 2026-11-30 |
| 决策 | 用 `rusqlite` 的 `bundled-sqlcipher-vendored-openssl` 替换自写 SQLCipher FFI |
| 原因 | 资料库 01 文档禁止 `rusqlite` 的原意是禁止明文 SQLite；生态内没有其他既合规又可直接使用的 SQLCipher 绑定 |
| 批准人 | 项目所有者（用户） |
| 约束 | 仅用于 SQLCipher 加密库；不得退化为明文 SQLite；零外联/`zeroize`/AI 写入闸等其余红线不变 |

该 ADR 同时写入 `schemas/ch02/README.md` 第 0 节，避免后续 Agent / Reviewer 误判。

---

## 2. 本机工具链实测

| 项目 | 实测结果 | 结论 |
| :--- | :--- | :--- |
| rustc | `1.100.0 (0ef1bc386 2026-11-09)` | 可用 |
| cargo | `1.100.0 (3acc79c0c 2026-11-05)` | 可用 |
| host | `x86_64-pc-windows-msvc` | 可用 |
| MSVC Build Tools | `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` | 可用 |
| MSVC 工具集 | `14.44.35207` | 可用 |
| `link.exe` | 存在 | 可用 |
| `nmake.exe` | BuildTools 内存在（不在 PATH，`cc`/openssl-src 可定位） | 可用 |
| `cl.exe` | 不在 PATH；`cc` 经 vswhere 自动定位 | 无阻塞 |
| Strawberry Perl | `5.42.3`（本次通过 winget 安装） | **新增依赖，已满足** |
| Git/Cygwin Perl | 缺 `Locale::Maketext::Simple` 等模块 | **不能用于 OpenSSL 构建** |
| cmake | 未安装 | 当前不需要 |
| nasm | 未安装 | 当前不需要（OpenSSL 以 `no-asm` 构建） |
| Cargo target 目录 | `D:\.cargo-target\anchor-vault` | **D 盘 ASCII 路径**，避开 C:，见下 |

### 2.1 新增工具链说明（如实报告）

`bundled-sqlcipher-vendored-openssl` 会从源码构建 OpenSSL 4.0.3，引入两个环境要求：

1. **Perl**：必须是 Strawberry Perl。Git 自带的 Cygwin Perl 无法完成 OpenSSL `Configure`。
   已安装 Strawberry Perl，并设置用户环境变量 `PERL=C:\Strawberry\perl\bin\perl.exe`。
2. **ASCII target 目录**：仓库路径 `D:\租界\一号大楼\...` 含中文时，OpenSSL 的 Perl
   构建脚本会报 `Can't open perl script "./Configure": Invalid argument`。
   构建产物已固定到 **D 盘 ASCII 路径** `D:\.cargo-target\anchor-vault`：项目级
   `src-tauri/.cargo/config.toml` 的 `[build] target-dir` 与用户环境变量
   `CARGO_TARGET_DIR` 双重生效，后续构建不会写入 C:。仅改变构建产物位置，
   不影响源码或应用数据。若仓库移到纯 ASCII 路径，可改用默认 `src-tauri/target/`。

以上两点已写入 `src-tauri/BUILDING.md`。

---

## 3. 已落地内容

### 3.1 数据契约

- `schemas/ch02/common.schema.json`
- `schemas/ch02/field_catalog.schema.json`（10 类全品类字段）
- 七张真相表：
  - `entities.schema.json`（entities + edges + groups）
  - `mail_messages.schema.json`
  - `ip_snapshots.schema.json`
  - `usage_events.schema.json`
  - `field_history.schema.json`
  - `appeal_logs.schema.json`
  - `registration_drafts.schema.json`
- `README.md`：ADR-001、表映射、红线规则、IPC 命令清单。

### 3.2 Rust

| 文件 | 内容 |
| :--- | :--- |
| `src-tauri/Cargo.toml` | `rusqlite 0.43` + `bundled-sqlcipher-vendored-openssl` |
| `src-tauri/build.rs` | 仅保留 `tauri_build::build()`（已移除自写 SQLCipher 编译） |
| `src/core/crypto.rs` | Argon2id、HKDF 四域子密钥、XChaCha20-Poly1305、SHA-256、`ZeroizeOnDrop` |
| `src/core/storage/hot.rs` | MessagePack + Zstd + XChaCha20-Poly1305 热图谱；1 MiB 上限；旧明文迁移 |
| `src/core/storage/cold.rs` | SHA-256 内容寻址 + Zstd + XChaCha20-Poly1305 冷块 |
| `src/core/storage/keys.rs` | 四域子密钥装载；正式 Argon2id 解锁入口预留 |
| `src/core/storage/sqlcipher/mod.rs` | rusqlite 安全封装：`PRAGMA key`、WAL、完整性检查、rekey |
| `src/core/storage/sqlcipher/migrations.rs` + `migrations/0001_ch02.sql` | 七表 + FTS5 + 单事务迁移 |
| `src/core/entities.rs` | CH-02 强类型镜像 |
| `src/core/fingerprint.rs` | CH-16 地址指纹 v1 |
| `src/ipc.rs` + `src/commands_ch02.rs` | IPC DTO + 15 个命令签名 |
| `src-tauri/THIRD_PARTY_NOTICES.md` | SQLCipher / OpenSSL / rusqlite 等许可证记录 |

### 3.3 IPC 命令状态

已实现：

- `vault_initialize_database`
- `vault_security_status`
- `vault_address_fingerprint`

其余 12 个 CH-02 查询命令按裁决保持 `NotImplemented`，Phase 2 再接真实 SQL：

`vault_list_entities`、`vault_get_entity`、`vault_query_edges`、`vault_list_mail_messages`、
`vault_list_ip_snapshots`、`vault_list_usage_events`、`vault_list_field_history`、
`vault_list_appeal_logs`、`vault_list_registration_drafts`、`vault_get_registration_draft`、
`vault_get_overview_snapshot`、`vault_get_mail_hub_snapshot`。

---

## 4. 验证结果

| 命令 | 结果 |
| :--- | :--- |
| `cargo check` | 通过，0 warning |
| `cargo build` | 通过（真实 Tauri 二进制链接成功） |
| `cargo test` | **68 passed / 0 failed** |
| SQLCipher 版本 | `4.20.0 community` |
| 错误密钥 | `DbError::InvalidKey`（rusqlite `ErrorCode::NotADatabase`） |
| 数据库明文检查 | 无 `SQLite format 3` 头，无插入的业务明文 |
| FTS5 | 可检索；仅索引 `display_name/entity_type/region_code` |
| `cargo tree --target x86_64-pc-windows-msvc` | 无 `reqwest/ureq/surf/hyper/tokio-tungstenite/sqlx`；`rusqlite` 为 ADR-001 批准项 |
| CSP | `default-src 'self'; connect-src 'none'; ...` |
| 新增文件 `rustfmt --check` | 通过 |

> `cargo fmt --check` 全局仍未绿：`src/commands.rs` 等 Kiro 先行文件存在历史格式漂移；
> 本轨新增/改写文件已单独 `rustfmt`，未批量改写其文件。

---

## 5. 已批准事项与剩余风险

1. **开发态密钥**：随机密钥文件方案已获批准，后续切片再接主密码 UI。
2. **12 个查询命令**：保持 `NotImplemented` 已获批准，Phase 2 再接 SQL。
3. **V0.1 `graph.schema.json` 与 CH-02 契约并存**：Kiro 当前仍消费 V0.1 命令；
   后续需要显式契约切换工单，避免双写。
4. **Tauri 移动目标**：`Cargo.lock` 中 `reqwest` 仅属于 Android/iOS 条件依赖；
   Windows 桌面构建不编译、不链接。启用移动端时需重新评估红线。
5. **数据目录/ACL**：当前沿用 `app_data_dir`（Windows 可能为 Roaming），
   `vault.master` 未设 NTFS ACL；正式版建议改用 `app_local_data_dir` 或用户选定目录，
   并配合主密码/ACL 方案。
6. **构建路径约束**：OpenSSL 源码构建不支持中文仓库路径，构建产物固定到
   `D:\.cargo-target\anchor-vault`（项目 `.cargo/config.toml` + 用户环境变量）；
   已写入 `BUILDING.md`，不是代码缺陷。
