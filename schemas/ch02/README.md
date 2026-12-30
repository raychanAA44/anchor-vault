<!-- ARCHIVE_REDIRECT_20261229 -->
> **历史契约归档跳转提示（2026-12-29 · `RD-20261229-01`）**：本文件正文为早期 `v4.4 Phase 1`（`Schema v1/v2`）契约初稿，仅保留 `ADR-001` 架构例外决策留痕。**现行唯一存储与 Schema 实施契约（`Schema v12` + `_meta('iso4217_jpy_minor_v1')`）请一律查阅 [`docs/impl_contracts/M02_存储与Schema实施契约_v1.2.md`](../../docs/impl_contracts/M02_存储与Schema实施契约_v1.2.md)（`v1.7`）**。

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

## 1. 文件、7 张 CH-02 基础真相域表与独立暂存闸表

### 1.1 7 张 CH-02 基础真相域表（`0001_ch02.sql`）

| # | 真相域表 | JSON Schema | 说明 |
| :--- | :--- | :--- | :--- |
| 1 | `entities & edges` | `entities.schema.json` | 全量实体、多对多关联边、用户隔离分组（含 `groups` / `entity_groups` / `entities_fts`） |
| 2 | `mail_messages` | `mail_messages.schema.json` | 邮件元数据；原始 EML / 正文 / 附件仅冷块指针 |
| 3 | `ip_snapshots` | `ip_snapshots.schema.json` | 不可变 IP 快照、`/24` 网段、ASN、风险分 |
| 4 | `usage_events` | `usage_events.schema.json` | 复制 / 显露 / 签名 / 验证码直拷事件流 |
| 5 | `field_history` | `field_history.schema.json` | 字段旧值压栈，支持复制与一键恢复 |
| 6 | `appeal_logs` | `appeal_logs.schema.json` | 申诉时间轴 + 本地敏感审计事件 |
| 7 | `registration_drafts` | `registration_drafts.schema.json` | 6 类勾选、三源状态、`[临时]` 资产、回执草稿 |
| 8 | `mail_channels` | `mail_channels.schema.json` | Phase 2A 邮箱通道配置与游标唯一真源（`EmailAttributes.mail_channel` 仅只读投影） |

### 1.2 独立 AI 零信任暂存闸表与事件分类元数据表（由 `0002_staging.sql` 引入）

| 表名 | JSON Schema | 说明 |
| :--- | :--- | :--- |
| `staging_proposals` | `staging_proposals.schema.json` | 独立 AI 零信任暂存闸表：解析器 / IMAP / MCP / IDE / 导入提案，人工审核（全量或按项）后事务合库 |
| `usage_event_kinds` | `usage_events.schema.json` | `usage_events.kind` 语义分类元数据表（11 行种子，对齐 `UsageKind` 枚举） |

全品类专属字段（身份 / 地址簿 / 银行卡 / 手机 / 邮箱 / 代理节点 / 浏览器容器 / 平台账号 / 云账号 / SSH 密钥）
集中在 `field_catalog.schema.json`，由 `entities.schema.json` 与 `staging_proposals.schema.json` 的 `if/then` 按 `entity_type` 绑定。

### 1.3 `usage_events.action` 与 `usage_events.kind` 语义分工及 v1 兼容

- **`action`（`UsageAction`，12 枚举）**：保留 `0001_ch02.sql` 冻结的底层交互原语约束（`private_copy` / `reveal` / `ssh_sign` / `totp_copy` / `password_copy` / `card_pan_copy` / `cvv_copy` / `address_copy` / `phone_copy` / `email_copy` / `field_restore` / `export`）。
- **`kind`（`UsageKind`，11 枚举）**：v2 新增语义细分列，与 `usage_event_kinds` 元数据表 1:1 对齐（`usage` / `copy` / `private_copy` / `reveal` / `ssh_sign` / `totp_copy` / `otp_copy` / `field_restore` / `export` / `audit` / `system`）。
- **v1 历史记录兼容与双向映射**：
  - 由 v1 升级至 v2 的历史行，由 `0002_staging.sql` `DEFAULT 'usage'` 自动落为 `kind = 'usage'`；缺省 `kind` 的旧版 JSON 在反序列化时同样归入 `UsageKind::Usage`（`'usage'`）。
  - `UsageKind::from_action(action)` 提供 `action → kind` 标准归类；写入仅含 v2 `kind`（如 `otp_copy` / `audit` / `system`）的事件时，通过 `UsageKind::compat_action()` 映射为兼容 `action`（如 `otp_copy → private_copy`、`audit/system → export`）以满足冻结的 v1 列约束并完整保留 `kind` 语义。

## 2. 不可违背的契约规则

1. **敏感原文零入表与提案冷块白名单**：密码、完整卡号、CVV、私钥、TOTP Secret、OAuth Token、邮箱原文/验证码/附件正文
   一律只以 `SecretRef` 或 `ColdBlobRef` 进入关系表、`staging_proposals.payload_json` 与 IPC DTO。`StagingPayload` 仅开放 `ColdBlobPointerField`（21 个指针白名单）与 `AllowedMetadataFieldPath`（非密元数据路径白名单），Schema 与 Rust `#[serde(deny_unknown_fields)]` 双重阻断明文密料字段。
2. **随卡账单单一事实源**：`CardAttributes.billing_address_id` 必填，指向 `address` 实体；
   历史注册地址使用不可变 `AddressSnapshot`，不得随地址簿更新而回写。
3. **多对多不落数组**：账号↔银行卡/邮箱/手机/地址等关系一律由 `edges` 表达；
   `bound_*_ids` 仅用于 IP 快照等不可变事件的事实固化，不作为第二写入口。
4. **聚合字段不存储**：身份名下资产、卡包、30 日取用频次、关联度数由图谱/事件实时推导。
5. **主键由后端签发**：前端不得自行生成 `EntityId`；所有自动/外部写入必须经 `staging_proposals` 人工确认。
6. **风险传导只写权重**：`risk_propagation` 的源实体状态必须是 `banned` / `risk_hold`。
7. **暂存提案并发锁与审计约束**：
   - `staging_proposals` 携带 `expected_target_revision`（`update` / `merge` / `archive` 且指定 `target_entity_id` 时 SQL 与 Schema 强制非空），`StagingEdgeItem` 同样可携带 `expected_target_revision`；非 `create` 边项在入闸时若未提供锚点，后端自动捕获当前 `edge_rev_{version}`，审批时与数据库版本严格比对；
   - 实体与边版本号取 `entities.version` / `edges.version`（`rev_{version}` / `edge_rev_{version}`），写路径 SQL 原子递增 `version = version + 1`，彻底禁止用同毫秒 `updated_at` 推导版本；
   - `ResolveStagingRequest` 传入 `selection` 与 `expected_target_revision`，`BEGIN IMMEDIATE` 事务起点一次性校验全部所选对象版本，防止审批期间目标被并发改写后静默覆盖；`Reject` 允许驳回过期提案且不受版本校验阻断；
   - 部分批准时仅推进“目标相同且原锚点等于本批 `pre_rev`”的残余项至 `post_rev`，不触碰未应用目标或锚点已失配的残项；每批审批（含驳回）同事务写入 `staging_resolution_logs`（`applied_entity_ids_json` / `applied_edge_ids_json` / `resolved_by` / `resolved_at` / `note`）；
   - SQL 级硬约束保证 `payload_json` / `diff_summary_json` 非空且为合法 JSON 对象（`json_valid` + `json_type = 'object'`），且 `pending` 态 `resolved_at`/`resolved_by` 必为空、`approved`/`rejected` 态必双非空；
   - 支持部分批准（`ResolveStagingResponse.remaining_items > 0` 时保留残余待审项并维持 `pending` 状态，待全部项审批完毕才置 `approved` 并清零 `remaining_items`）。

8. **风险传导确定性权重（`core::risk`）**：封禁源系数 `1.0`、高危拒付源系数 `0.8`；七类资产命中权重为地址指纹 `0.9`、银行卡 `0.85`、邮箱 `0.8`、手机 `0.75`、`/24`（IPv6 `/48`）`0.7`、SSH 指纹 `0.65`、浏览器容器 `0.6`，直接边基数 `1.0`（以上权重再乘源系数）。`preflight_score` 严格按 CH-05 §5.2 的 `100/80/45/20/12/3` 计分并饱和至 `0..=255`；`Err >= 80`、`Warn >= 28`，其余 `Ok`。
9. **图谱投影口径**：`Taint` 优先于 `Conflict` 优先于 `Shadow` 优先于 `Ok`；`tainted_node_count` 按节点 `risk_state` 统计，`shadow_edge_count` / `conflict_edge_count` 按边 `risk_state` 统计；`sensitive` 覆盖身份/卡/邮箱/手机/SSH/云账号及任意密料指针。
10. **全量批准保留审计快照**：`remaining_items == 0` 时提案置 `approved`，但保留原 `payload_json`（`StagingPayload` Schema 要求至少 1 项）作为已应用变更的可追溯快照；`edges` 表无 `archived` 列，边 `archive` 项按删除该关系实现；审批合库后命令层同步重建 `AdjacencyIndex`。

## 3. 版本与迁移

- JSON 契约版本：`schema_version = "ch02.1"`（字符串，出现在每份文档顶层）。
- SQLCipher 迁移版本：整数，存于 `_meta.schema_version`；两者独立。
- `schema_version = 1`：`src-tauri/src/core/storage/migrations/0001_ch02.sql`（7 张 CH-02 基础真相域表，已冻结不可改）。
- `schema_version = 2`：`src-tauri/src/core/storage/migrations/0002_staging.sql` 增量引入
  独立暂存闸表 `staging_proposals`（含 3 条索引与 JSON/审计/版本锚点硬约束）、`usage_events.kind` 语义列与 `usage_event_kinds` 元数据表（11 行种子）。
- `schema_version = 3`：`src-tauri/src/core/storage/migrations/0003_monotonic_version_audit.sql` 增量引入
  `entities.version` / `edges.version` 严格单调版本列与 `staging_resolution_logs` 审批审计表；`0001` / `0002` 保持冻结只读。
- `schema_version = 4`：`src-tauri/src/core/storage/migrations/0004_mail_channels_and_pattern.sql` 增量引入
  `mail_channels` 通道唯一真源（回填并清理旧 `EmailAttributes.mail_channel` 内嵌副本）、`mail_messages` 通道/UID 去重/净化视图/软删扩展、脱敏 `mail_messages_fts` 及其同事务 INSERT/UPDATE/软删触发器、以及 `password_patterns` / `password_fingerprints`（`password-hmac/v1`）；`0001`–`0003` 保持冻结只读。
  `sqlcipher/migrations.rs` 先获取 `BEGIN IMMEDIATE` SQLite 写锁再读取 `_meta.schema_version`，所有待执行迁移的 DDL 与版本写入在单事务内原子提交，任一失败整体回滚。
- 任何字段增删必须先改本目录，再改 Rust 镜像与 SQL 迁移；禁止跨端私自加字段。

## 4. 校验方式

`cargo test` 中的 `contract_tests` 与 `migrations::tests` 会：

1. 解析本目录全部 JSON Schema（Draft 2020-12）；
2. 校验 Rust 样例序列化结果 100% 通过对应 Schema（含 `staging_proposals.schema.json`、`usage_events.schema.json` 与明文密料拒绝反例）；
3. 校验 7 张 CH-02 基础真相域表 + `staging_proposals` / `usage_event_kinds` 关键列与 CHECK 约束在 SQL 迁移中存在；
4. 校验 `entity_type` 与 `attributes.kind` 一致；
5. 真实打开加密 SQLCipher 执行带数据 `v1 → 最新版本` 升级、重开幂等跳过、双连接并发竞争初始化与失败事务原子回滚；
6. 校验 P1A + P1B 全量线协议 JSON 样例与脱敏 `Debug` / `ZeroizeOnDrop` / 统一错误码规则。

前端仅消费 IPC DTO，不直接读取本目录之外的数据库文件。

## 5. CH-02 IPC 线协议与错误码规范

### 5.1 统一错误结构与存储线码迁移规则

所有 CH-02 命令失败统一返回 `IpcError { code: IpcErrorCode, message: String, detail?: String }`：

- **规范线码枚举（10 项，`snake_case`）**：`not_implemented`、`invalid_argument`、`not_found`、`conflict`、`crypto_locked`、`rate_limited`、`validation_failed`、`storage`、`forbidden`、`internal`。
- **存储错误线码统一声明（`storage_error` → `storage`）**：
  - 本契约已移除冗余枚举项 `IpcErrorCode::StorageError`，**唯一规范存储错误线码为 `"storage"`（`IpcErrorCode::Storage`）**；
  - `IpcErrorCode::Storage` 保留 `#[serde(alias = "storage_error")]` 仅用于向后兼容反序列化历史旧报文（输入 `"storage_error"` 归一为 `Storage`，序列化输出永远为 `"storage"`）；
  - 前后端代码及测试**禁止**再主动发射或分支判断 `"storage_error"`，一律以 `"storage"` 为唯一判据。

### 5.2 完整命令映射总表（Baseline + P1A + P1B）

> 调用参数列明 Tauri `invoke(cmd, args)` 顶层 JSON 键名；`-` 表示空参数 `{}`（或省略）。

#### A. Phase 0 基线命令（已注册于 `commands_ch02.rs`）

| 命令名称 | 阶段 | 状态 | Request 包装键 & DTO | Response DTO | 规范 ErrorCode |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault_initialize_database` | P0 | 已实现 | `-` | `DatabaseInitResult` | `storage` |
| `vault_security_status` | P0/P1B | 已实现（锁态绝不开库） | `-` | `VaultSecurityStatus`（`cipher_integrity: Option<bool>`） | `storage` |
| `vault_address_fingerprint` | P0 | 已实现 | `request: AddressFingerprintRequest` | `AddressFingerprintResponse` | `invalid_argument` |
| `vault_list_entities` | P0/P1A | 已实现（P1A 批 1） | `query: EntityQuery` | `Page<EntitySummary>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_get_entity` | P0/P1A | 已实现（P1A 批 1） | `entity_id: String` | `EntityDetail` | `crypto_locked`, `not_found`, `storage` |
| `vault_query_edges` | P0/P1A | 已实现（P1A 批 1） | `query: EdgeQuery` | `EdgeNeighborhood` | `crypto_locked`, `not_found`, `invalid_argument`, `storage` |
| `vault_list_mail_messages` | P0/P1A | 已实现（P1A 批 1） | `query: MailMessageQuery` | `Page<MailMessage>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_ip_snapshots` | P0/P1A | 已实现（P1A 批 1） | `query: IpSnapshotQuery` | `Page<IpSnapshot>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_usage_events` | P0/P1A | 已实现（P1A 批 1） | `query: UsageEventQuery`（含 `kind`） | `Page<UsageEvent>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_field_history` | P0/P1A | 已实现（P1A 批 1） | `query: FieldHistoryQuery` | `Page<FieldHistoryEntry>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_appeal_logs` | P0/P1A | 已实现（P1A 批 1） | `query: AppealLogQuery` | `Page<AppealLog>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_registration_drafts` | P0/P1A | 已实现（P1A 批 1） | `query: RegistrationDraftQuery` | `Page<RegistrationDraft>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_get_registration_draft` | P0/P1A | 已实现（P1A 批 1） | `draft_id: String` | `RegistrationDraft` | `crypto_locked`, `not_found`, `storage` |
| `vault_get_overview_snapshot` | P0/P1A | 已实现（P1A 批 1） | `-` | `OverviewSnapshot` | `crypto_locked`, `storage` |
| `vault_get_mail_hub_snapshot` | P0/P2A | 已实现（P1A 批 1） | `-` | `MailHubSnapshot` | `crypto_locked`, `storage` |

#### B. P1A 写入 / 暂存 / 风险 / 图谱命令（DTO 已于 `ipc.rs` 冻结）

| 命令名称 | 阶段 | 契约状态 | Request 包装键 & DTO | Response DTO | 规范 ErrorCode |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault_upsert_entity` | P1A | DTO 冻结 | `request: UpsertEntityRequest` | `Entity` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `conflict`, `storage` |
| `vault_delete_entity` | P1A | DTO 冻结（替换 V0.1） | `request: DeleteEntityRequest` | `DeleteEntityResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |
| `vault_restore_entity` | P1A | DTO 冻结 | `request: RestoreEntityRequest` | `Entity` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |
| `vault_upsert_edge` | P1A | DTO 冻结（替换 V0.1） | `request: UpsertEdgeRequest` | `Edge` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `conflict`, `storage` |
| `vault_delete_edge` | P1A | DTO 冻结 | `request: DeleteEdgeRequest` | `DeleteEdgeResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_rebind_edge` | P1A | DTO 冻结 | `request: RebindEdgeRequest` | `RebindEdgeResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |
| `vault_rollback_field` | P1A | DTO 冻结 | `request: RollbackFieldRequest` | `RollbackFieldResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |
| `vault_save_registration_draft` | P1A | DTO 冻结 | `request: SaveRegistrationDraftRequest` | `RegistrationDraft` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `storage` |
| `vault_commit_registration` | P1A | DTO 冻结 | `request: CommitRegistrationRequest` | `CommitRegistrationResponse` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `conflict`, `storage` |
| `vault_list_staging_proposals` | P1A | 已实现（批 2） | `query: ListStagingQuery` | `Page<StagingProposal>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_resolve_staging_proposal` | P1A | 已实现（批 2） | `request: ResolveStagingRequest` | `ResolveStagingResponse` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `conflict`, `storage` |
| `vault_get_risk_propagation` | P1A | 已实现（批 2） | `entity_id: String` | `RiskPropagationReport` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_preflight_score` | P1A | 已实现（批 2） | `request: PreflightScoreRequest` | `PreflightScoreResponse` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_get_graph_projection` | P1A | 已实现（批 2） | `-` | `GraphProjectionResponse` | `crypto_locked`, `storage` |

> 上表 9 项核心写入（实体 / 回收站 / 边 / 字段回滚 / 注册草稿与提交）已在 P1A 批 1 全部接入 SQLCipher 真实事务；
> 暂存闸 3 项与风险/图谱 3 项已由批 2 `P1A-BE-RISK` 接入真实 SQLCipher 实现（风险传导七类资产特征、
> 注册预检三梯队公式、图谱风险投影、`BEGIN IMMEDIATE` 原子审批与部分批准残余回槽）。

#### C. P1B 信封 / 口令强度 / 锁屏命令（DTO 已于 `ipc.rs` 冻结）

| 命令名称 | 阶段 | 契约状态 | Request 包装键 & DTO | Response DTO | 规范 ErrorCode |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault_probe_envelope` | P1B | DTO 冻结（无开库探测） | `-` | `VaultEnvelopeProbeResponse` | `storage`, `internal` |
| `vault_check_passphrase_strength` | P1B | DTO 冻结（`ZeroizeOnDrop`） | `request: CheckPassphraseStrengthRequest` | `CheckPassphraseStrengthResponse` | `invalid_argument` |
| `vault_forge_master_key` | P1B | DTO 冻结（`ZeroizeOnDrop`） | `request: ForgeMasterKeyRequest` | `ForgeMasterKeyResponse` | `invalid_argument`, `validation_failed`, `conflict`, `storage`, `internal` |
| `vault_unlock` | P1B | DTO 冻结（`ZeroizeOnDrop`） | `request: UnlockVaultRequest` | `UnlockVaultResult` | `rate_limited`, `invalid_argument`, `crypto_locked`, `storage` |
| `vault_lock` | P1B | DTO 冻结 | `-` | `LockVaultResult` | `storage`, `internal` |
| `vault_rotate_passphrase` | P1B | DTO 冻结（`ZeroizeOnDrop`，仅重包裹 RootKey） | `request: RotatePassphraseRequest` | `RotatePassphraseResponse` | `crypto_locked`, `rate_limited`, `validation_failed`, `invalid_argument`, `storage` |
| `vault_private_copy` | P1B | DTO 冻结（`ZeroizeOnDrop`，隐私剪贴板） | `request: PrivateCopyRequest` | `PrivateCopyResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_get_security_prefs` | P1B | 已实现（非密偏好） | `-` | `SecurityPrefs` | `storage` |
| `vault_update_security_prefs` | P1B | 已实现（非密偏好） | `request: SecurityPrefs` | `SecurityPrefs` | `invalid_argument`, `storage` |
| `vault_touch_activity` | P1B | 已实现（空闲心跳） | `-` | `ActivityHeartbeatResponse` | `storage` |

> 含口令或恢复短语的 DTO（`ForgeMasterKeyRequest`、`ForgeMasterKeyResponse`、`CheckPassphraseStrengthRequest`、`UnlockVaultRequest`、`RotatePassphraseRequest`、`PrivateCopyRequest`）一律直接 `#[derive(Zeroize, ZeroizeOnDrop)]`，并配备脱敏 `Debug` 永不打印明文密料。`SecurityPrefs` 只允许 `idle_lock_minutes ∈ {5,15,30,60}` 与 `clipboard_ttl_secs ∈ {15,30,60}`；`vault.envelope`、`vault.db` 与冷块互不越界改写。

#### D. P1A 批 1 后端闭环增量命令（只增不改既有 29 个命令形状）

| 命令名称 | 阶段 | 契约状态 | Request 包装键 & DTO | Response DTO | 规范 ErrorCode |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault_record_usage_event` | P1A | 已实现 | `request: RecordUsageEventRequest` | `UsageEvent`（含 `kind`） | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_seal_secret` | P1A | 已实现 | `request: SealSecretRequest`（`ZeroizeOnDrop`） | `SecretRef` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_reveal_secret` | P1A | 已实现 | `request: RevealSecretRequest` | `RevealSecretResponse`（`ZeroizeOnDrop`） | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_list_groups` | P1A | 已实现 | `-` | `Vec<Group>` | `crypto_locked`, `storage` |
| `vault_upsert_group` | P1A | 已实现 | `request: UpsertGroupRequest` | `Group` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_create_staging_proposal` | P1A | 已实现（批 2） | `request: CreateStagingProposalRequest` | `StagingProposal` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |

- `RecordUsageEventRequest`：`action` 与 `kind` 至少提供一个；缺省 `action` 走 `kind.compat_action()`，缺省 `kind` 走 `UsageKind::from_action(action)`，后端签发 `id` 写入 `usage_events.kind`。
- `SealSecretRequest.plaintext` 与 `RevealSecretResponse.plaintext` 均参与 `Zeroize`，脱敏 `Debug` 永不打印明文；`kind` / `hint` 通过 `#[zeroize(skip)]` 保留非密语义。
- 本批同时收口 12 项读查询与 9 项核心写命令：仅在 `VaultSessionState::Unlocked` 开库，`Locked` 态 `vault_security_status` 不读库、不创建 `vault.db`，统一返回 `locked: true` / `cipher_integrity: null` / `envelope_status: integrity_unchecked`。
- 批 2 `P1A-BE-RISK` 入口（`vault_list_staging_proposals`、`vault_create_staging_proposal`、`vault_resolve_staging_proposal`、`vault_get_risk_propagation`、`vault_preflight_score`、`vault_get_graph_projection`）已在 `lib.rs` 注册并全部接入真实实现；`Locked` 态统一返回 `crypto_locked`，审批合库后同步重建 `AdjacencyIndex`。

#### E. Phase 2A 邮箱中枢、隔离 Sidecar、本地工具与习惯公式命令（DTO 已于 `ipc.rs` 冻结）

> `mail-bridge` 独立 workspace 二进制（`crates/mail-bridge`）仅通过 stdio JSON-Lines 与主 crate 通信，发布打包按 Tauri `externalBin` 三元组命名 `mail-bridge-<target-triple>[.exe]`（运行时仅校验受保护可执行目录绝对路径，禁相对 PATH）。

| 命令名称 | 批次 | 契约状态 | Request 包装键 & DTO | Response DTO | 规范 ErrorCode |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vault_list_mail_channels` | P2A-1 | DTO 冻结 | `-` | `Vec<MailChannelView>` | `crypto_locked`, `storage` |
| `vault_upsert_mail_channel` | P2A-1 | DTO 冻结（`ZeroizeOnDrop`） | `request: UpsertMailChannelRequest` | `MailChannelView` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `conflict`, `storage` |
| `vault_delete_mail_channel` | P2A-1 | DTO 冻结 | `request: DeleteMailChannelRequest` | `DeleteMailChannelResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `storage` |
| `vault_sync_mail_channel` | P2A-1 | DTO 冻结 | `request: SyncMailChannelRequest` | `SyncMailChannelResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `conflict`, `forbidden`, `storage` |
| `vault_import_eml` | P2A-1 | DTO 冻结（`ZeroizeOnDrop`） | `request: ImportEmlRequest` | `ImportEmlResponse` | `crypto_locked`, `invalid_argument`, `validation_failed`, `not_found`, `storage` |
| `vault_search_mail_messages` | P2A-1 | DTO 冻结 | `query: MailSearchQuery` | `Page<MailMessageListItem>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_get_mail_sanitized_body` | P2A-1 | DTO 冻结 | `request: GetMailSanitizedBodyRequest` | `MailSanitizedBodyResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_mark_mail_read` | P2A-1 | DTO 冻结 | `request: MarkMailReadRequest` | `MailMessage` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_soft_delete_mail` | P2A-1 | DTO 冻结 | `request: SoftDeleteMailRequest` | `SoftDeleteMailResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_create_appeal_from_mail` | P2A-1 | DTO 冻结 | `request: CreateAppealFromMailRequest` | `AppealLog` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_discover_unmanaged_accounts` | P2A-1 | DTO 冻结 | `request: DiscoverUnmanagedMailRequest` | `DiscoverUnmanagedMailResponse` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_get_active_mail_otp` | P2A-1 | DTO 冻结（零明文） | `request: GetActiveMailOtpRequest` | `Option<MailOtpBannerDto>` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_list_mailbox_accounts` | P2A-1 | DTO 冻结 | `request: ListMailboxAccountsRequest` | `Vec<MailboxBoundAccountSummary>` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_run_local_tool` | P2A-2 | 已实现（P2A-2） | `request: LocalToolRequest` | `LocalToolResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `storage` |
| `vault_probe_ollama` | P2A-2 | 已实现（P2A-2）（仅 `127.0.0.1`） | `-` | `ProbeOllamaResponse` | `internal` |
| `vault_run_console_command` | P2A-2 | 已实现（P2A-2） | `request: ConsoleRunRequest` | `ConsoleRunResponse` | `crypto_locked`, `invalid_argument`, `validation_failed`, `storage` |
| `vault_list_password_patterns` | P2A-2 | 已实现（P2A-2） | `-` | `Vec<PasswordPatternSummary>` | `crypto_locked`, `storage` |
| `vault_upsert_password_pattern` | P2A-2 | 已实现（P2A-2）（`ZeroizeOnDrop`） | `request: UpsertPasswordPatternRequest` | `PasswordPatternSummary` | `crypto_locked`, `invalid_argument`, `validation_failed`, `storage` |
| `vault_generate_pattern_password` | P2A-2 | 已实现（P2A-2）（`ZeroizeOnDrop`） | `request: GeneratePatternPasswordRequest` | `GeneratePatternPasswordResponse` | `crypto_locked`, `invalid_argument`, `not_found`, `validation_failed`, `conflict`, `storage` |
| `vault_check_password_collision` | P2A-2 | 已实现（P2A-2）（`ZeroizeOnDrop`） | `request: CheckPasswordCollisionRequest` | `CheckPasswordCollisionResponse` | `crypto_locked`, `invalid_argument`, `storage` |
| `vault_backfill_password_hmac` | P2A-2 | 已实现（P2A-2） | `-` | `BackfillPasswordHmacResponse` | `crypto_locked`, `storage` |

- P2A-2 已接入 `HKDF_DOMAIN_PWD_HMAC = "anchor-vault/password-hmac/v1"` 第五域子密钥与 RFC 2104 HMAC-SHA256；密码模板仅以 `SecretKind::PasswordPattern` 冷块引用落库，关系表保存 `template_ref_json`（含脱敏 hint）。
- 解锁/创建会话时幂等回填 `password_fingerprints`（`hmac_version = "password-hmac/v1"`，`_meta.password_hmac_backfill_v1 = 1`，`password_patterns.backfill_completed = 1`）；实体保存与注册提交在写事务内再次复核跨实体密码碰撞。
- `vault_reveal_secret` 在 Phase 2A 起对 `SecretKind::VerificationCode` 硬返回 `forbidden` / `validation_failed` 拒绝解封，验证码复制统一走 `vault_private_copy(cold_blob_id)` 并在 Rust 侧完成加盐 OTP JSON 解包与 TTL 校验。
