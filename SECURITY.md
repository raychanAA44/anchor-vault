# Anchor Vault 安全白皮书与威胁模型（SECURITY.md）

> **生效基准**：`feat/v6-1-fullstack-merge`（v1.5 / Wave R5.5 安全加固基线 · `LATEST_SCHEMA_VERSION = 10`）
> **核心定位**：纯离线优先（Zero Outbound by Default）、人机共治的个人数字身份与凭据控制面。

---

## 一、密码学原语与内存零化边界

| 安全域 | 实装原语 / 实现 | 防护目标与约束 |
| :--- | :--- | :--- |
| **主密钥派生** | Argon2id（内存 ≥ 64 MiB）+ 16B 随机盐 | 抵抗离线 GPU/ASIC 暴力破解 |
| **子密钥隔离** | HKDF-SHA256 独立域标签（`db` / `hot` / `cold` / `mail` / `pwd_hmac` / `sync` / `autofill` / `backup`） | 杜绝跨域密钥复用与密文代换 |
| **热数据主库** | `rusqlite (bundled-sqlcipher-vendored-openssl)` + SQLCipher 4 WAL | 全库静态加密；高敏字段（密码/CVV/TOTP/备份码/PIN/邮件正文与 OTP）严禁进入 FTS5 索引 |
| **冷块物理隔离** | Zstd 压缩 + XChaCha20-Poly1305 + SHA-256 内容寻址（`cold/<prefix>/<sha256>.avcb`） | 两阶段临时文件 `fsync` + 原子重命名，零悬空指针；主密码轮换零重写海量冷块 |
| **内存与剪贴板清零** | `zeroize` / `ZeroizeOnDrop` / `Zeroizing<T>`；全局唯一 `clipboardLease` + 锁屏 `PRAGMA wal_checkpoint(TRUNCATE)` | 锁屏/退出/失焦触发单总线即时抹除明文缓冲、前端状态数组与系统剪贴板 |
| **不可篡改审计** | `audit_chain_events` 前后咬合 SHA-256 哈希链（`prev_hash \|\| entry_hash`） | 高敏读取、审批裁决、轮换与销毁执行「先落盘回执、后执行销毁」前置门禁，开库自动全链校验 |

---

## 二、威胁模型与责任边界矩阵

Anchor Vault 明确区分三类攻击场景的防线能力与边界假设，拒绝含糊宣传：

| 威胁类别 | 攻击者能力假设 | 当前防护机制 | 明确边界与加固路线（Wave R5.5） |
| :--- | :--- | :--- | :--- |
| **1. 离线磁盘窃取 / 备份泄露** | 获取关机或锁屏状态下的 `vault.envelope`、`vault.db`、`cold/` 或云盘 `.avdelta` 副本 | Argon2id + SQLCipher 4 + XChaCha20-Poly1305；全新安装默认落盘 `LocalAppData` 规避 Roaming 漫游同步 | **完全防护**（前提为主口令具备足够熵值，24 词恢复卡妥善离线保管） |
| **2. 网络侧被动截获 / 远端投毒 / SSRF** | 监控本机外联、诱导访问恶意 URL / 追踪像素 / 3xx 重定向 / DNS Rebinding | 前端 CSP `connect-src 'none'`；Rust 零 `reqwest/hyper/ureq/surf/tokio`；全仓精确 **`11/11`** `# ALLOW_V4_NET:`；解包 IPv4-mapped IPv6 封杀私网与 CGNAT 并直连已验 `SocketAddr`；`exec.http` 硬禁 3xx | **完全防护**；需定期维护 `11/11` 出网审计红线 |
| **3. 同用户活体恶意进程 / 受提示词注入的 AI 代理** | 与桌面金库运行在同一 OS 用户会话下，可访问本地 Named Pipe、读宿主配置或诱骗代理执行命令 | 外向 MCP 管道具备 256-bit 握手令牌、`McpSessionBoundary` 强隔离、人工审批、`staging_proposals` 写气闸、4 编码反回显清洗与 Fail-Closed `--coding-guard` Hook | **纵深防御（Wave R5.5 正在闭环全部侧门）**：<br>1. 若攻击者已完全接管 OS 内核或注入桌面主进程内存，超出用户态软件防线；<br>2. 同用户侧门加固中：`RD-R5.5-01`（Native Bridge 双向配对）、`RD-R5.5-02`（Windows Hello Passport KSP 硬绑定）、`RD-R5.5-03`（`--inject-env` 洁净室与反回显）。 |

---

## 三、零外连白名单治理（`# ALLOW_V4_NET:` 11/11 守恒）

所有联网代码必须集中登记 `// # ALLOW_V4_NET: <purpose_id>`，默认全部关闭，仅在用户显式启用时按最小协议触发：
- **主核（6 处，`src-tauri/src/core/`）**：`ollama.rs`（仅本机回环）、`sync/webdav.rs`、`net_probe.rs`、`inward_search.rs`、`ai_provider/mod.rs`、`mcp_server/http_proxy.rs`；
- **独立邮件侧车（5 处，`crates/mail-bridge/src/`）**：`http.rs`、`imap_fetcher.rs`、`socks5.rs`（强制代理隔离组阻断直连）。

---

## 四、漏洞披露与响应流程

- 任何涉及加密解封、IPC 越权、管道鉴权绕过、反回显绕过或 SSRF 的安全缺陷，**禁止直接作为普通 Feature 混改**，必须立项为 `AVOffice/requests/RD-*` 安全止血单，配对独立红队对抗断言（`ADV-*`）并经 `judge`（只读复核）签收后方可合并 `master`。
- 发布前须附带 `SHA256SUMS` 校验清单，且所有尚未在干净宿主机实机验证的 OS 原生安全能力一律诚实标注 `UNVERIFIED / LOCAL ONLY`。
