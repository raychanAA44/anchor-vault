# Anchor Vault 安全白皮书与威胁模型（SECURITY.md · v2.6.1）

> **生效基准**：`master`（**`v2.6.1`** · `LATEST_SCHEMA_VERSION = 12` + `_meta('iso4217_jpy_minor_v1')` · **`239/239`** `vault_*` IPC · `# ALLOW_V4_NET: = 11/11` · 对齐 **`RD-20261229-01` / `RD08`**）
> **权威对齐**：`D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SECURITY_BOUNDARIES_AND_HOST_GATES.md`（`v2.6.1`）
> **核心定位**：纯离线优先（Zero Outbound by Default）、人机共治的个人数字身份与凭据控制面。

---

## 一、密码学原语与内存零化边界

| 安全域 | 实装原语 / 实现 | 防护目标与约束 |
| :--- | :--- | :--- |
| **主密钥派生** | Argon2id（内存 ≥ 64 MiB）+ 16B 随机盐 | 抵抗离线 GPU/ASIC 暴力破解 |
| **子密钥隔离** | HKDF-SHA256 独立域标签（`db` / `hot` / `cold` / `mail` / `pwd_hmac` / `sync` / `autofill` / `backup`） | 杜绝跨域密钥复用与密文代换（双端 `autofill_index.enc` 16B `hkdf_salt` 同源） |
| **热数据主库** | `rusqlite (bundled-sqlcipher-vendored-openssl)` + SQLCipher 4 WAL（`Schema v12`） | 全库静态加密；只读 MCP 会话硬设 `PRAGMA query_only = ON`（`DB-27`）；高敏字段严禁进入 FTS5 索引 |
| **冷块物理隔离** | Zstd 压缩 + XChaCha20-Poly1305 + SHA-256 内容寻址（`cold/<prefix>/<sha256>.avcb`） | 两阶段临时文件 `fsync` + 原子重命名；`v6.rs` 与 `essentials` 高敏密料强制落冷块并纳入 `collect_live_cold_blob_ids()` GC 根集 |
| **离线容灾、共享与浮水印** | 无分支恒定时间 GF(256) Shamir M-of-N（纸卡/Base64 双格式）+ SLIP-0039 4B HMAC；`ShareGroupKey` IETF `X-Wing` 校验；FIDO CXF；RFC 9901 只读 `dc+sd-jwt`（拒 `alg: "none"`）；零字库税 PNG/JPEG 中文浮水印（`tauri::ipc::Response` + `spawn_blocking`） | 离线可验证分片重组、抗时序侧信道、无第三方字体外联与零 Base64 二进制返回 |
| **内存与剪贴板清零** | `ZeroizingAllocator` + `zeroize` / `ZeroizeOnDrop` + `PRAGMA shrink_memory` + 锁屏会话隔离 WebView2 销毁重建；全站唯一 `vault_private_copy` 剪贴板租约 + `ColdStart` 强制 3 词门与原地清零数组 | 锁屏/退出/失焦经唯一 `requestVaultLock()` 总线即时抹除明文缓冲、前端状态数组与系统剪贴板 |
| **防篡改审计链** | `audit_chain_events` 前后咬合 SHA-256 哈希链 + 同库 `_meta` 尾锚防截断 | 高敏操作「先落盘、后销毁」；诚实边界：防应用层删尾/清表，不宣称对抗持有主密钥且同步改写 `_meta` 的离线攻击者 |

---

## 二、威胁模型与坦诚边界披露

| 威胁类别 | 防护现状 | 坦诚边界与明确非承诺项 |
| :--- | :--- | :--- |
| **1. 离线磁盘窃取 / 备份泄露** | Argon2id + SQLCipher 4 + XChaCha20-Poly1305；全新安装默认落盘 `LocalAppData` | 依赖主口令熵值与 24 词恢复卡/Shamir 分片离线保管 |
| **2. 网络外泄 / 追踪像素 / SSRF** | 前端 CSP `connect-src 'none'`；Rust 零 `reqwest/hyper/ureq/surf/tokio`；全仓精确 **`11/11`** `# ALLOW_V4_NET:`；解包 IPv4-mapped IPv6 封杀私网与 CGNAT；`exec.http` 三维 ACL + 硬禁 3xx | 需持续守恒 `11/11` 受控出网白名单（详见 §三） |
| **3. 同用户恶意进程 / AI 代理投毒** | 256-bit 双向配对 Named Pipe（`ADV-17`）、`McpSessionBoundary`、双轴正交审批 + `argv_sha256` 强绑 + `16 KiB` 脱敏 `raw_payload_json`、独立 `917,504 B` 侧车 `anchor-mcp-bridge`（10 工具 Coding Shield + Claude/Cursor `onFailure: "block"` & `PostToolUse` + Git `pre-commit` 前置 Fail-Closed + Windows 尾点/NTFS ADS 壳层阻断 + `from_command` 盲封）、`--inject-env` 洁净室 + 4 编码反回显 | 若攻击者已接管 OS 内核或注入主进程内存，超出用户态软件边界；传统 NSIS（`.exe`）安装包不具备 MSIX Package Family Name（PFN）级隔离，Windows Hello `KeyCredentialManager` 提供「Windows 用户 + 设备级」边界（MSIX Passkey Provider 规划于 `v3.0`） |
| **4. 过境检查（Travel Mode）** | `travel_mode.rs` 激活前硬校验真实快照或 `_meta.last_avbackup_sha256` 备选锚点（拒收伪造 64-hex）+ 隐藏分组物理删除 + `VACUUM` + `PRAGMA wal_checkpoint(TRUNCATE)` + `.db-wal == 0` 硬断言（`DB-25`）+ 前端锁屏级状态清零 | **仅防御单次过境现场检查**，不承诺对抗多次磁盘映像比对或 SSD/NAND FTL 磨损均衡物理取证；扩展 10s 内存缓存即时失效（`AUD-V26-41`）挂账 `v2.6.1` |
| **5. 移动端与伴生扩展** | Android 16 纯 Framework 壳（5 权限、0 `INTERNET`、`AnchorAutofillUnlockActivity` `exported=false`、`ADV-21` 跨源 iframe / 明文 HTTP / 两步登录 N1 拒止 + 12 组 JVM、`ps16k :autofill 7,228 KB < 10 MiB`）；伴生扩展 `28,235 B / 28,494 B (余 259 B) / 30,720 B`（`2.6.0`，`ADV-20`） | `AnchorStrongBoxKeystore` 现阶段 `.setUserAuthenticationRequired(false)` 由 Activity/BiometricPrompt 应用层门控，硬件级 `CryptoObject` 排入 `v3.0`；物理 ARM64 16 KB + StrongBox 与 macOS/iOS 真机在实机签收前一律诚实标 `UNVERIFIED` |

### 明确未实装功能诚实声明（严禁误标为 `v2.6.0` 已上线特性）
以下架构设计文档中提及的远期能力在当前主干**尚无运行期业务逻辑实现**（仅留规格或表结构预留）：
- **Duress 4 槽胁迫诱饵库**（全仓 Rust 逻辑为 `0`）；
- **`emergency_policies` 死人开关（`dead_mans_switch`）业务逻辑**（仅 `0012` SQL 建表预留）；
- **阅后即焚一次性加密分享**；
- **`packs_specs` 运行期声明式扩展包热加载器**（仅 `_TEMPLATE.md` 规范模板，排入 `v3.0`）；
- **真非对称 X-Wing `ShareGroup` 密钥交换**（当前为信封头/密文长度校验闭环，完整非对称 KEM 排入 `v3.0`）。

---

## 三、受控出网白名单治理（`# ALLOW_V4_NET:` 精确 `11/11` 守恒）

所有真实 TCP/TLS 连接出口必须集中挂牌 `// # ALLOW_V4_NET: <purpose_id>`，默认全部关闭：
- **主核（6 处，`src-tauri/src/core/`）**：`ollama.rs`（仅本机回环）、`sync/webdav.rs`、`net_probe.rs`、`inward_search.rs`、`ai_provider/mod.rs`、`mcp_server/http_proxy.rs`；
- **独立邮件侧车（5 处，`crates/mail-bridge/src/`）**：`http.rs`、`imap_fetcher.rs`、`socks5.rs`（强制代理隔离组阻断直连）。

---

## 四、发版供应链、终验门禁与漏洞披露

- **可验证发布供应链**：正式发行版本必须经 `scripts/sign-release-artifacts.ps1` 随 NSIS 安装包、侧车与 APK 同步发布离线 PGP 签名 `.asc` 与完整 `SHA256SUMS.txt`；发现 P0/P1 阻断缺陷之候选包必须无损隔离作废禁发（如 `5d50a3e` 废包已隔离至 `AVOffice/tmp/_superseded_release_v2.6.0_5d50a3e/`，现行 `206e2e2` 洁净四件套归档于 `AVOffice/tmp/release-v2.6.0/`）。
- **锁屏内存倾印门禁**：Win11 干净宿主终验（Hyper-V Gen2 + vTPM `AV-E2E` 15 分钟混合终验）必测解锁读取高敏字段 → 锁屏 → 主进程与 WebView2 渲染进程 `.DMP` 扫明文 `TOTAL_HITS == 0`。
- **已知开放 P2 透明挂账**：不可信 `.kdbx` KDF 硬上限（`AUD-V26-34`）、解码前像素炸弹与 BMP 统一限幅（`AUD-V26-35`）、导入 `probe/preview` 前置锁校（`AUD-V26-36`）及前后端 64 KiB Bloom 统一（`AUD-V26-37/38`）已登记 `RD-20261229-01` 排入 `v2.6.1`。
