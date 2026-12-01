# CH-02 数据契约（v4.4 Phase 1）

## 0. 架构例外记录 ADR-001（已批准）

| 项目 | 内容 |
| :--- | :--- |
| **日期** | 2026-11-30 |
| **状态** | 已批准，既定决策；后续 Agent / Reviewer 不得再按违规误用处理 |
| **决策** | 基线轨的 SQLCipher 访问层由「自写最小 FFI」切换为 `rusqlite` 的 `bundled-sqlcipher-vendored-openssl` feature。 |
| **原因** | 资料库 01 文档「禁止 rusqlite」的原意是禁止**明文 SQLite** 落盘；生态内没有其他既满足零外联/非明文、又可直接使用的 SQLCipher 绑定。经项目所有者明确批准，对 `rusqlite` 作一次性例外放宽。 |
| **约束** | 仅允许用于 SQLCipher 加密数据库；不得退化为明文 SQLite；不得引入网络客户端 crate；密钥仍走 `PRAGMA key` + 四域子密钥；热/冷物理隔离不变。 |
| **批准人** | 项目所有者（用户） |

> 该 ADR 高于 01 文档中「禁止 rusqlite」的字面约束，但**不**放宽零外联、加密落盘、`zeroize`、AI 零信任写入闸等其他红线。

本目录是 Anchor Vault **基线轨** 的前后端共同数据契约，权威来源为
`D:\Obsidian\程序开发\moneymoney\02_data_model_fields.md`（CH-02）。
Rust 镜像类型位于 `src-tauri/src/core/entities.rs`，IPC DTO 位于 `src-tauri/src/ipc.rs`。

## 1. 文件与七张本地真相表

| # | 真相表 | JSON Schema | 说明 |
| :--- | :--- | :--- | :--- |
| 1 | `entities & edges` | `entities.schema.json` | 全量实体、多对多关联边、用户隔离分组 |
| 2 | `mail_messages` | `mail_messages.schema.json` | 邮件元数据；原始 EML / 正文 / 附件仅冷块指针 |
| 3 | `ip_snapshots` | `ip_snapshots.schema.json` | 不可变 IP 快照、`/24` 网段、ASN、风险分 |
| 4 | `usage_events` | `usage_events.schema.json` | 复制 / 显露 / 签名 / 验证码直拷事件流 |
| 5 | `field_history` | `field_history.schema.json` | 字段旧值压栈，支持复制与一键恢复 |
| 6 | `appeal_logs` | `appeal_logs.schema.json` | 申诉时间轴 + 本地敏感审计事件 |
| 7 | `registration_drafts` | `registration_drafts.schema.json` | 6 类勾选、三源状态、`[临时]` 资产、回执草稿 |
| 8 | `staging_proposals` | `staging_proposals.schema.json` | AI 零信任写入闸：解析器 / IMAP / MCP / IDE / 导入提案，人工审核后事务合库 |

全品类专属字段（身份 / 地址簿 / 银行卡 / 手机 / 邮箱 / 代理节点 / 浏览器容器 / 平台账号 / 云账号 / SSH 密钥）
集中在 `field_catalog.schema.json`，由 `entities.schema.json` 的 `if/then` 按 `entity_type` 绑定。

`usage_events.kind` 是取用事件的语义细分（`usage` / `copy` / `private_copy` / `reveal` / `ssh_sign` /
`totp_copy` / `otp_copy` / `field_restore` / `export` / `audit` / `system`），11 类元数据由
`usage_event_kinds` 表统一登记（kind、category、description），不得在代码中散落硬编码分类。

## 2. 不可违背的契约规则

1. **敏感原文零入表**：密码、完整卡号、CVV、私钥、TOTP Secret、OAuth Token、邮箱原文/验证码/附件正文
   一律只以 `SecretRef.cold_blob_id` 或 `ColdBlobRef.blob_id` 进入关系表与 IPC DTO。
2. **随卡账单单一事实源**：`CardAttributes.billing_address_id` 必填，指向 `address` 实体；
   历史注册地址使用不可变 `AddressSnapshot`，不得随地址簿更新而回写。
3. **多对多不落数组**：账号↔银行卡/邮箱/手机/地址等关系一律由 `edges` 表达；
   `bound_*_ids` 仅用于 IP 快照等不可变事件的事实固化，不作为第二写入口。
4. **聚合字段不存储**：身份名下资产、卡包、30 日取用频次、关联度数由图谱/事件实时推导。
5. **主键由后端签发**：前端不得自行生成 `EntityId`；所有写入必须经 `Staging Inbox` 人工确认。
6. **风险传导只写权重**：`risk_propagation` 的源实体状态必须是 `banned` / `risk_hold`。

## 3. 版本与迁移

- JSON 契约版本：`schema_version = "ch02.1"`（字符串，出现在每份文档顶层）。
- SQLCipher 迁移版本：整数，存于 `_meta.schema_version`；两者独立。
- `schema_version = 1`：`src-tauri/src/core/storage/migrations/0001_ch02.sql`（七张本地真相表，已冻结不可改）。
- `schema_version = 2`：`src-tauri/src/core/storage/migrations/0002_staging.sql` 增量新增
  `staging_proposals`（含 3 条索引）、`usage_events.kind` 语义列与 `usage_event_kinds` 元数据表（11 行种子）。
  迁移由 `sqlcipher/migrations.rs` 的 `LATEST_SCHEMA_VERSION = 2` 顺序执行，单事务失败整体回滚。
- 任何字段增删必须先改本目录，再改 Rust 镜像与 SQL 迁移；禁止跨端私自加字段。

## 4. 校验方式

`cargo test` 中的 `contract_tests` 会：

1. 解析本目录全部 JSON Schema（Draft 2020-12）；
2. 校验 Rust 样例序列化结果 100% 通过对应 Schema（含 `staging_proposals.schema.json`）；
3. 校验七张表名 / 关键列在 SQL 迁移中存在；
4. 校验 `entity_type` 与 `attributes.kind` 一致；
5. 真实打开加密 SQLCipher 并执行 `initialize()`，断言 `schema_version = 2`、`staging_proposals` /
   `usage_event_kinds` 存在，且 `usage_events` 默认与显式 `kind` 写入均成功。

前端仅消费 IPC DTO，不直接读取本目录之外的数据库文件。

## 5. CH-02 IPC 命令（Phase 1 基线）

| 命令 | 状态 | 说明 |
| :--- | :--- | :--- |
| `vault_initialize_database` | 已实现 | 惰性打开 SQLCipher 并执行迁移 |
| `vault_security_status` | 已实现 | 返回 cipher/SQLite 版本、完整性、热/冷存储算法 |
| `vault_address_fingerprint` | 已实现 | CH-16 地址指纹 v1 |
| `vault_list_entities` | 签名冻结 | 实体分页查询（未接 SQL） |
| `vault_get_entity` | 签名冻结 | 实体详情 + 邻边 + 风险 |
| `vault_query_edges` | 签名冻结 | N 跳邻域 |
| `vault_list_mail_messages` | 签名冻结 | 邮件元数据分页 |
| `vault_list_ip_snapshots` | 签名冻结 | IP 快照分页 |
| `vault_list_usage_events` | 签名冻结 | 取用事件分页 |
| `vault_list_field_history` | 签名冻结 | 字段历史分页 |
| `vault_list_appeal_logs` | 签名冻结 | 申诉/审计日志分页 |
| `vault_list_registration_drafts` | 签名冻结 | 注册草稿分页 |
| `vault_get_registration_draft` | 签名冻结 | 草稿详情 |
| `vault_get_overview_snapshot` | 签名冻结 | 总览聚合 |
| `vault_get_mail_hub_snapshot` | 签名冻结 | 邮箱中枢聚合 |

所有命令参数/返回值定义在 `src-tauri/src/ipc.rs`；查询命令当前明确返回
`IpcErrorCode::NotImplemented`，不得用假空数组冒充已接通。

### 5.1 S0-CONTRACT DTO 冻结（P1A / P1B）

`src-tauri/src/ipc.rs` 已冻结后续切片依赖的全部写入、暂存、风险、图谱与信封 DTO：

- **P1A 写入 / 暂存 / 风险 / 图谱**：`UpsertEntityRequest`、`DeleteEntityRequest/Response`、
  `RestoreEntityRequest`、`UpsertEdgeRequest`、`DeleteEdgeRequest`、`RebindEdgeRequest/Response`、
  `RollbackFieldRequest/Response`、`SaveRegistrationDraftRequest`、`CommitRegistrationRequest/Response`、
  `StagingSource/Action/Status`、`StagingProposal`、`ListStagingQuery`、`ResolveStagingAction/Request/Response`、
  `RiskSeverityTier`、`RiskPropagationReport`、`PreflightScoreRequest/Response`、`PreflightCandidateScore`、
  `GraphNodeRiskState`、`GraphProjectionNode/Edge/Group/Response`。
- **P1B 信封 / 锁屏 / 安全状态**：`EnvelopeStatus`、`Argon2Params`、`PassphraseStrengthLevel/Report`、
  `RecoverySlot`、`ForgeMasterKeyRequest`、`UnlockVaultRequest/Result`、`LockVaultResult`、
  `VaultSecurityStatus`（`dev_key_mode` 已被 `dev_mode` 取代）。
- 含口令的请求结构体使用自定义 `Debug` 脱敏，并在 `Drop` 中调用 `zeroize::Zeroize` 清零。
- `IpcErrorCode` 新增 `RateLimited` / `ValidationFailed` / `Storage`，并提供
  `crypto_locked` / `rate_limited` / `validation_failed` / `conflict` / `not_found` 构造器。

