# M02 实施契约 · SQLCipher 存储、加密冷块与风控引擎（v1.2 · 现行生效 · v1.5 实装定稿 · 对齐 `89ad826`）

> **文档层级**：第三层 · 模块施工技术参照（实施契约层 · 编号 `1 / 3`）
> **归属模块与波次**：`[[M02_内核加密存储与风控引擎]] (v2.1)` · **Wave R1 现行生效（`schema_version = 2`）** · **v1.5 实装定稿：`LATEST_SCHEMA_VERSION = 10`（`0001`→`0010` 顺序迁移）；Wave R6 的 `Schema v11–v12` 保持冻结预留、未实装未启动**
> **消费对象**：`commander`、`dev-worker`、`judge`（按本文件直接敲代码与写黑盒断言，严禁自由增删列名、破坏索引隔离或私改加密信封字节序）。

---

## 一、金库磁盘布局与 SQLCipher 初始化契约

### 1.1 单金库目录物理结构
```text
<vault_root>/
├── vault.envelope            # 非敏感明文头：vault_id、16B 盐、Argon2id 参数、双/三槽位 DEK 信封
├── vault.db                   # SQLCipher 4 加密主库（WAL 模式）
├── vault.db-wal               # SQLCipher 加密 WAL（随锁定/退出执行 TRUNCATE checkpoint）
├── vault.db-shm               # SQLite 共享内存索引（不含业务明文）
├── cold/                # SHA-256 前两位分桶：cold/ab/<64-hex>.avcb
└── snapshots/                 # 30 步加密快照区：snap_<unix_ms>_v<schema_version>.avsnap
```

### 1.2 `vault.envelope` 严格 JSON Schema
```json
{
  "format_version": 1,
  "vault_id": "av_01J9X...",
  "salt_hex": "<32-hex-chars (16 bytes CSPRNG)>",
  "kdf": {
    "algorithm": "argon2id",
    "memory_kib": 65536,
    "iterations": 3,
    "parallelism": 4
  },
  "envelopes": {
    "password": {
      "nonce_hex": "<48-hex-chars (24 bytes)>",
      "ciphertext_hex": "<96-hex-chars (32B DEK + 16B Poly1305 tag)>",
      "updated_at": 1764374400
    },
    "recovery_bip39": {
      "nonce_hex": "<48-hex-chars>",
      "ciphertext_hex": "<96-hex-chars>",
      "verified_at": 1764374400
    },
    "biometric_local": null
  }
}
```
* **HKDF-SHA256 域派生公式（固定盐 = `vault_id` UTF-8 字节）**：
  * `k_sqlcipher = HKDF-SHA256(ikm=DEK, salt=vault_id, info="av.v1.sqlcipher", len=32)`
  * `k_coldblob  = HKDF-SHA256(ikm=DEK, salt=vault_id, info="av.v1.coldblob",  len=32)`
  * `k_mailcred  = HKDF-SHA256(ikm=DEK, salt=vault_id, info="av.v1.mailcred",  len=32)`
  * `k_sync      = HKDF-SHA256(ikm=DEK, salt=vault_id, info="av.v1.sync",      len=32)`
  * `k_autofill  = HKDF-SHA256(ikm=DEK, salt=vault_id, info="av.v1.autofill",  len=32)`

### 1.3 SQLCipher 打开与锁定 PRAGMA 序列（严禁乱序）
```sql
-- 1. 注入 32 字节 raw key（严禁传明文密码让 SQLCipher 重复 PBKDF2）
PRAGMA key = "x'<64-hex-chars-of-k_sqlcipher>'";
PRAGMA cipher_compatibility = 4;
PRAGMA cipher_page_size = 4096;
PRAGMA kdf_iter = 1;                  -- KDF 已由 Argon2id + HKDF 完成，此处设为 1 避免双重阻塞
PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;

-- 2. 校验密钥有效性（失败立即返回 crypto_locked / INVALID_PASSWORD）
SELECT count(*) FROM sqlite_master;

-- 3. 工程安全与并发参数
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;            -- 删除页立即零覆写
PRAGMA busy_timeout = 5000;
```
* **锁屏 / 退出收口顺序**：执行 `PRAGMA wal_checkpoint(TRUNCATE);` → 关闭连接池 → 调用 `zeroize` 清零内存 `DEK` 与全部 HKDF 子密钥。

---

## 二、Wave R1 冻结版 SQLCipher DDL（`schema_version = 1`）

> 所有时间戳均为 UTC Unix 秒（`INTEGER`），除非字段名明确带 `_ms`。所有 ID 采用带前缀的 ULID（如 `ent_01J...`、`edg_01J...`）。

```sql
-- ============================================================================
-- 1. 元数据与全局运行配置（单行表，id 恒为 1）
-- ============================================================================
CREATE TABLE vault_settings (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version          INTEGER NOT NULL DEFAULT 1,
    theme_mode              TEXT    NOT NULL DEFAULT 'dark'   CHECK (theme_mode IN ('dark', 'light')),
    locale                  TEXT    NOT NULL DEFAULT 'zh-CN'  CHECK (locale IN ('zh-CN', 'en-US')),
    idle_lock_sec           INTEGER NOT NULL DEFAULT 900      CHECK (idle_lock_sec IN (300, 900, 1800, 3600)),
    clipboard_ttl_sec       INTEGER NOT NULL DEFAULT 30       CHECK (clipboard_ttl_sec IN (15, 30, 60)),
    auto_remask_sec         INTEGER NOT NULL DEFAULT 5        CHECK (auto_remask_sec BETWEEN 3 AND 30),
    totp_clock_offset_sec   INTEGER NOT NULL DEFAULT 0        CHECK (totp_clock_offset_sec BETWEEN -300 AND 300),
    pattern_template_json   TEXT    NOT NULL DEFAULT '{"template":"{site_code:3}-{rand_alpha:4}{rand_digits:4}{sym:1}"}',
    net_ip_probe_enabled    INTEGER NOT NULL DEFAULT 0        CHECK (net_ip_probe_enabled IN (0, 1)),
    net_ip_probe_endpoint   TEXT    NOT NULL DEFAULT 'https://api.ipify.org?format=json',
    failed_unlock_count     INTEGER NOT NULL DEFAULT 0        CHECK (failed_unlock_count >= 0),
    unlock_locked_until     INTEGER NOT NULL DEFAULT 0,
    last_backup_verified_at INTEGER,
    updated_at              INTEGER NOT NULL
);

-- ============================================================================
-- 2. 自定义隔离分组
-- ============================================================================
CREATE TABLE groups (
    id                            TEXT    PRIMARY KEY, -- grp_<ulid>
    name                          TEXT    NOT NULL UNIQUE,
    sort_order                    INTEGER NOT NULL DEFAULT 0,
    cross_group_isolation_enabled INTEGER NOT NULL DEFAULT 1 CHECK (cross_group_isolation_enabled IN (0, 1)),
    color_token                   TEXT,
    created_at                    INTEGER NOT NULL,
    updated_at                    INTEGER NOT NULL,
    deleted_at                    INTEGER
);

-- ============================================================================
-- 3. 独立地址簿（支持随卡账单指针与拉丁/CJK 双轨指纹）
-- ============================================================================
CREATE TABLE addresses (
    id                TEXT    PRIMARY KEY, -- addr_<ulid>
    label             TEXT    NOT NULL,
    country_code      TEXT    NOT NULL,    -- ISO-3166-1 alpha-2 或自定义细分码如 US-DE
    state_province    TEXT,
    city              TEXT,
    street            TEXT    NOT NULL,
    postal_code       TEXT,
    raw_text          TEXT    NOT NULL,
    script_branch     TEXT    NOT NULL CHECK (script_branch IN ('latin', 'cjk_zh', 'cjk_ja', 'fallback')),
    fingerprint_hash  TEXT    NOT NULL,    -- 截断 32 位小写 hex SHA-256
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    deleted_at        INTEGER
);
CREATE INDEX idx_addresses_fp ON addresses(fingerprint_hash);

-- ============================================================================
-- 4. 正交核心实体表（底座 + 业务账号）
-- ============================================================================
CREATE TABLE entities (
    id                         TEXT    PRIMARY KEY, -- ent_<ulid>
    entity_kind                TEXT    NOT NULL CHECK (entity_kind IN (
                                   'identity', 'card', 'phone', 'email',
                                   'proxy', 'server', 'ssh_key', 'browser_profile', 'account'
                               )),
    service_category           TEXT    CHECK (service_category IS NULL OR service_category IN (
                                   'cloud', 'ai', 'finance', 'dev', 'subscription', 'network', 'social', 'custom'
                               )),
    platform_key               TEXT,   -- 规范化平台键（如 aws / google / oracle），account 必填
    title                      TEXT    NOT NULL,    -- 主展示标识（非高敏，如 "AWS Prod" / "Visa *4829"）
    alias_l0                   TEXT    NOT NULL,    -- 脱敏代号（如 "Card_US_01" / "Email_01"）
    group_id                   TEXT    REFERENCES groups(id) ON DELETE SET NULL,
    region_code                TEXT,                -- 如 US / JP / US-CA / JP-TYO
    status                     TEXT    NOT NULL DEFAULT 'active' CHECK (status IN (
                                   'active', 'cooldown', 'appealing', 'banned', 'out', 'migrated'
                               )),
    is_ephemeral               INTEGER NOT NULL DEFAULT 0 CHECK (is_ephemeral IN (0, 1)),
    is_pinned                  INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
    billing_address_id         TEXT    REFERENCES addresses(id) ON DELETE SET NULL,
    billing_address_mode       TEXT    NOT NULL DEFAULT 'follow_card' CHECK (billing_address_mode IN ('follow_card', 'independent')),
    public_meta_json           TEXT    NOT NULL DEFAULT '{}', -- 仅非高敏字段：登录 URL、卡尾号、发卡行、月费、备注摘要
    secret_payload_json        TEXT    NOT NULL DEFAULT '{}', -- 高敏字段：密码、完整卡号、CVV、TOTP Secret、恢复码、API Key（严禁进 FTS5）
    password_hashes_json       TEXT    NOT NULL DEFAULT '[]', -- 仅保存 Argon2/SHA256 加盐口令指纹，用于习惯公式防撞库
    registration_snapshot_json TEXT,                          -- 不可变注册背景快照（注册地址、邮编、出口 IP、时间）
    cold_blob_id               TEXT,                          -- 指向 cold/<prefix>/<sha256>.avcb
    expires_at                 INTEGER,
    last_rotated_at            INTEGER,
    created_at                 INTEGER NOT NULL,
    updated_at                 INTEGER NOT NULL,
    deleted_at                 INTEGER                        -- 非空表示处于 30 天回收站
);
CREATE INDEX idx_entities_kind_group   ON entities(entity_kind, group_id, deleted_at);
CREATE INDEX idx_entities_platform     ON entities(platform_key, status, deleted_at);
CREATE INDEX idx_entities_expires      ON entities(expires_at) WHERE deleted_at IS NULL AND expires_at IS NOT NULL;
CREATE INDEX idx_entities_cold_blob    ON entities(cold_blob_id) WHERE cold_blob_id IS NOT NULL;

-- ============================================================================
-- 5. 多对多有向关联边
-- ============================================================================
CREATE TABLE entity_edges (
    id               TEXT    PRIMARY KEY, -- edg_<ulid>
    source_entity_id TEXT    NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    target_entity_id TEXT    NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation_type    TEXT    NOT NULL CHECK (relation_type IN (
                         'owns', 'login_email', 'recovery_email',
                         'primary_card', 'backup_card', 'bound_phone',
                         'recovery_phone', 'uses_proxy', 'uses_address',
                         'uses_ssh_key', 'uses_browser_profile', 'hosts_secret'
                     )),
    is_primary       INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    env_lock_json    TEXT,   -- 登录态环境锁：{proxy_entity_id, ua_hash, browser_profile_id}
    meta_json        TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    deleted_at       INTEGER,
    UNIQUE(source_entity_id, target_entity_id, relation_type)
);
CREATE INDEX idx_edges_source ON entity_edges(source_entity_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_edges_target ON entity_edges(target_entity_id) WHERE deleted_at IS NULL;

-- ============================================================================
-- 6. 字段变更历史版本栈（支持字段级与批次级撤销）
-- ============================================================================
CREATE TABLE field_history (
    id             TEXT    PRIMARY KEY, -- hist_<ulid>
    batch_id       TEXT,                -- 批量导入 / AI 注入事务批次 ID
    entity_id      TEXT    REFERENCES entities(id) ON DELETE CASCADE,
    edge_id        TEXT    REFERENCES entity_edges(id) ON DELETE SET NULL,
    field_path     TEXT    NOT NULL,    -- 如 "secret_payload.password" / "edge.primary_card"
    old_value_json TEXT,
    new_value_json TEXT,
    change_source  TEXT    NOT NULL CHECK (change_source IN (
                       'inline_edit', 'register_commit', 'graph_rebind',
                       'assistant_inject', 'import_commit', 'rollback'
                   )),
    note           TEXT,
    created_at     INTEGER NOT NULL
);
CREATE INDEX idx_history_entity ON field_history(entity_id, created_at DESC);
CREATE INDEX idx_history_batch  ON field_history(batch_id) WHERE batch_id IS NOT NULL;

-- ============================================================================
-- 7. 永久风险指纹墓碑表（严禁随回收站物理清理级联删除）
-- ============================================================================
CREATE TABLE risk_tombstones (
    id                 TEXT    PRIMARY KEY, -- tomb_<ulid>
    source_entity_id   TEXT    NOT NULL,    -- 历史实体 ID（故意不建 ON DELETE CASCADE 外键）
    source_platform    TEXT    NOT NULL,
    reason_code        TEXT    NOT NULL CHECK (reason_code IN ('banned', 'risk_event', 'manual_taint')),
    address_fp_hash    TEXT,
    card_entity_id     TEXT,
    email_entity_id    TEXT,
    phone_entity_id    TEXT,
    ip_subnet_key      TEXT,                -- IPv4 /24 或 IPv6 /48
    ssh_pubkey_fp      TEXT,
    browser_profile_id TEXT,
    recorded_at        INTEGER NOT NULL
);
CREATE INDEX idx_tomb_addr   ON risk_tombstones(address_fp_hash) WHERE address_fp_hash IS NOT NULL;
CREATE INDEX idx_tomb_card   ON risk_tombstones(card_entity_id)  WHERE card_entity_id IS NOT NULL;
CREATE INDEX idx_tomb_email  ON risk_tombstones(email_entity_id) WHERE email_entity_id IS NOT NULL;
CREATE INDEX idx_tomb_phone  ON risk_tombstones(phone_entity_id) WHERE phone_entity_id IS NOT NULL;
CREATE INDEX idx_tomb_subnet ON risk_tombstones(ip_subnet_key)   WHERE ip_subnet_key IS NOT NULL;

-- ============================================================================
-- 8. 申诉工单与高敏审计日志
-- ============================================================================
CREATE TABLE appeal_logs (
    id              TEXT    PRIMARY KEY, -- apl_<ulid>
    entity_id       TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    event_type      TEXT    NOT NULL CHECK (event_type IN (
                        'incident', 'appeal_submit', 'platform_reply',
                        'resolved', 'risk_waiver', 'recovery_view_audit'
                    )),
    error_code      TEXT,
    case_id         TEXT,
    trigger_tags    TEXT    NOT NULL DEFAULT '[]', -- JSON string array
    followup_due_at INTEGER,
    summary         TEXT,
    created_at      INTEGER NOT NULL
);
CREATE INDEX idx_appeal_entity ON appeal_logs(entity_id, created_at DESC);

-- ============================================================================
-- 9. 本地行为事件流（驱动 14 天衰减分与 60 日声呐脉冲）
-- ============================================================================
CREATE TABLE usage_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id   TEXT    NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    action_type TEXT    NOT NULL CHECK (action_type IN (
                    'copy_password', 'copy_totp', 'copy_card',
                    'copy_cvv', 'copy_secret', 'ssh_sign', 'open_detail'
                )),
    weight      REAL    NOT NULL DEFAULT 1.0,
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_usage_recent ON usage_events(created_at DESC, entity_id);

-- ============================================================================
-- 10. 注册台草稿与 [临时] 资产暂存表
-- ============================================================================
CREATE TABLE registration_drafts (
    id                    TEXT    PRIMARY KEY, -- drf_<ulid>
    platform_name         TEXT    NOT NULL,
    platform_key          TEXT    NOT NULL,
    service_category      TEXT    NOT NULL,
    group_id              TEXT    REFERENCES groups(id) ON DELETE SET NULL,
    region_code           TEXT,
    detail_mode           TEXT    NOT NULL DEFAULT 'basic' CHECK (detail_mode IN ('basic', 'full')),
    source_mode           TEXT    NOT NULL DEFAULT 'rule'  CHECK (source_mode IN ('manual', 'rule', 'assistant')),
    selected_slots_json   TEXT    NOT NULL DEFAULT '{}', -- 6 类底座勾选 ID 与随卡/独立地址标志
    ephemeral_assets_json TEXT    NOT NULL DEFAULT '[]', -- 草稿态 [临时] 资产，删草稿即随行清空
    form_payload_json     TEXT    NOT NULL DEFAULT '{}',
    risk_waivers_json     TEXT    NOT NULL DEFAULT '[]', -- 经物理摩擦确认的豁免项记录
    detected_ip           TEXT,
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

-- ============================================================================
-- 11. 待审变更队列（零信任唯一批量落库闸）
-- ============================================================================
CREATE TABLE staging_proposals (
    id                TEXT    PRIMARY KEY, -- stg_<ulid>
    source            TEXT    NOT NULL CHECK (source IN (
                          'import_2step', 'paste_compile', 'sync_conflict',
                          'mcp_external', 'sentinel_scan'
                      )),
    status            TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'committed', 'discarded')),
    summary           TEXT    NOT NULL,
    diff_payload_json TEXT    NOT NULL,
    warnings_json     TEXT    NOT NULL DEFAULT '[]',
    created_at        INTEGER NOT NULL,
    resolved_at       INTEGER
);
CREATE INDEX idx_staging_pending ON staging_proposals(status, created_at DESC);

-- ============================================================================
-- 12. IP 快照表（Wave R1 记录注册 IP，Wave R4 扩展健康度沙盒分）
-- ============================================================================
CREATE TABLE ip_snapshots (
    id           TEXT    PRIMARY KEY, -- ips_<ulid>
    entity_id    TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    ip_address   TEXT    NOT NULL,
    ip_version   INTEGER NOT NULL CHECK (ip_version IN (4, 6)),
    subnet_key   TEXT    NOT NULL, -- IPv4: "a.b.c.0/24", IPv6: "xxxx:xxxx:xxxx::/48"
    asn          TEXT,
    country_code TEXT,
    postal_code  TEXT,
    ip_type      TEXT    NOT NULL DEFAULT 'unknown' CHECK (ip_type IN ('residential', 'isp', 'datacenter', 'mobile', 'unknown')),
    risk_score   REAL,
    source       TEXT    NOT NULL, -- "manual" / "r1_ip_probe" / "sandbox_ipquality"
    captured_at  INTEGER NOT NULL
);
CREATE INDEX idx_ip_subnet ON ip_snapshots(subnet_key);

-- ============================================================================
-- 13. 邮箱中枢向前兼容表（Wave R2 激活，Wave R1 仅建空表以保迁移稳定）
-- ============================================================================
CREATE TABLE mail_channels (
    id               TEXT    PRIMARY KEY, -- mch_<ulid>
    email_entity_id  TEXT    NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    provider_type    TEXT    NOT NULL CHECK (provider_type IN ('gmail_oauth', 'outlook_oauth', 'cloudflare', 'imap', 'proton_bridge')),
    proxy_entity_id  TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    cred_cold_blob   TEXT,   -- HKDF 域 3 加密凭证指针
    sync_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (sync_enabled IN (0, 1)),
    last_synced_at   INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE mail_messages (
    id                TEXT    PRIMARY KEY, -- msg_<ulid>
    channel_id        TEXT    NOT NULL REFERENCES mail_channels(id) ON DELETE CASCADE,
    remote_uid        TEXT    NOT NULL,
    sender_domain     TEXT    NOT NULL,
    sender_address    TEXT    NOT NULL,
    subject_sanitized TEXT    NOT NULL, -- 剥离潜在 4–8 位连续验证码数字后的安全主题摘要
    category          TEXT    NOT NULL DEFAULT 'general' CHECK (category IN ('otp', 'notice', 'billing', 'appeal', 'marketing', 'general')),
    otp_expires_at    INTEGER,
    eml_cold_blob_id  TEXT,             -- 原始 EML 正文与含验证码内容仅存加密冷块，严禁明文入表或进 FTS5
    received_at       INTEGER NOT NULL,
    UNIQUE(channel_id, remote_uid)
);
CREATE INDEX idx_mail_received ON mail_messages(channel_id, received_at DESC);

-- ============================================================================
-- 14. FTS5 安全白名单全文索引（严禁写入任何 secret_payload_json 字段）
-- ============================================================================
CREATE VIRTUAL TABLE entities_fts USING fts5(
    entity_id UNINDEXED,
    title,
    alias_l0,
    platform_key,
    region_code,
    group_name,
    public_search_text,
    tokenize = 'unicode61 remove_diacritics 2'
);
```


---

## 二（续）、Wave R1 / v6.1 顺序迁移 DDL（`0002_v6_schema.sql` · `schema_version = 1 -> 2`）

> **迁移纪律**：完整包裹于单次 SQLCipher 事务内，迁移前强制生成 30 步加密快照；历史 `entities.status IN ('out', 'retired')` 无损映射为 `'archived'`；重建 `entities` 与 `entity_edges` 约束以启用唯一 7 态枚举与 `sso_provider` 边类型。

```sql
-- ============================================================================
-- Migration 0002_v6_schema.sql (schema_version = 1 -> 2, 对齐前端 v0.8 R6.1–R6.6)
-- ============================================================================

-- 1. vault_settings 增补分级掩码、当前档案作用域、自定义汇率与 R6.6 全生命周期安全开关
ALTER TABLE vault_settings ADD COLUMN masking_mode           TEXT    NOT NULL DEFAULT 'head_tail' CHECK (masking_mode IN ('head_tail', 'head_only', 'full'));
ALTER TABLE vault_settings ADD COLUMN active_profile_id      TEXT    NOT NULL DEFAULT 'all';
ALTER TABLE vault_settings ADD COLUMN custom_fx_rates_json   TEXT    NOT NULL DEFAULT '{}';
ALTER TABLE vault_settings ADD COLUMN close_action           TEXT    NOT NULL DEFAULT 'tray' CHECK (close_action IN ('tray', 'lock_quit'));
ALTER TABLE vault_settings ADD COLUMN background_blur_shield INTEGER NOT NULL DEFAULT 1 CHECK (background_blur_shield IN (0, 1));
ALTER TABLE vault_settings ADD COLUMN lock_on_minimize       INTEGER NOT NULL DEFAULT 0 CHECK (lock_on_minimize IN (0, 1));

-- 2. 新增：个人档案表（BaseAssetCategory: profiles）
CREATE TABLE profiles (
    id               TEXT    PRIMARY KEY, -- prf_<ulid>
    name             TEXT    NOT NULL,
    is_default       INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    default_currency TEXT    NOT NULL DEFAULT 'CNY' CHECK (default_currency IN ('CNY', 'USD', 'JPY', 'EUR', 'HKD')),
    accent_color     TEXT    NOT NULL DEFAULT '#CAA862',
    ext_fields_json  TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    deleted_at       INTEGER
);

-- 3. 新增：日用凭据表（BaseAssetCategory: essentials，Wi-Fi / 设备 / PIN / 路由器）
CREATE TABLE essentials (
    id                TEXT    PRIMARY KEY, -- ess_<ulid>
    profile_id        TEXT    NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    kind              TEXT    NOT NULL CHECK (kind IN ('wifi', 'device', 'pin', 'router')),
    label             TEXT    NOT NULL,
    secret_value_enc  TEXT    NOT NULL, -- 加密密料载荷，严禁进入 FTS5
    pinned_home       INTEGER NOT NULL DEFAULT 1 CHECK (pinned_home IN (0, 1)),
    ssid              TEXT,
    wifi_security     TEXT    CHECK (wifi_security IS NULL OR wifi_security IN ('WPA', 'WEP', 'nopass')),
    wifi_hidden       INTEGER NOT NULL DEFAULT 0 CHECK (wifi_hidden IN (0, 1)),
    ext_fields_json   TEXT    NOT NULL DEFAULT '{}',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    deleted_at        INTEGER
);
CREATE INDEX idx_essentials_profile ON essentials(profile_id, deleted_at);

-- 4. 新增：账号付费订阅账本表（billingLedger 真相源，金额使用整数分防浮点误差）
CREATE TABLE subscriptions (
    id                TEXT    PRIMARY KEY, -- sub_<ulid>
    account_id        TEXT    NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    payment_method_id TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    cycle             TEXT    NOT NULL CHECK (cycle IN ('monthly', 'quarterly', 'yearly', 'one_time')),
    amount_minor      INTEGER NOT NULL CHECK (amount_minor >= 0),
    currency          TEXT    NOT NULL CHECK (currency IN ('CNY', 'USD', 'JPY', 'EUR', 'HKD')),
    next_renewal_at   INTEGER,
    auto_renew        INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0, 1)),
    status            TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'trial', 'paused', 'canceled')),
    source_mail_id    TEXT    REFERENCES mail_messages(id) ON DELETE SET NULL,
    ext_fields_json   TEXT    NOT NULL DEFAULT '{}',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_subs_account ON subscriptions(account_id, status);
CREATE INDEX idx_subs_renewal ON subscriptions(next_renewal_at) WHERE status IN ('active', 'trial');

-- 5. 新增：注册模板表（支持旧号克隆派生与自定义模板沉淀）
CREATE TABLE registration_templates (
    id                   TEXT    PRIMARY KEY, -- tpl_<ulid>
    name                 TEXT    NOT NULL,
    profile_id           TEXT    REFERENCES profiles(id) ON DELETE SET NULL,
    enabled_fields_json  TEXT    NOT NULL DEFAULT '[]',
    preset_bindings_json TEXT    NOT NULL DEFAULT '{}',
    source_account_id    TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    deleted_at           INTEGER
);

-- 6. 新增：横向拓展持久化表（自定义平台 / 自定义二级子类）
CREATE TABLE custom_registry_items (
    id           TEXT    PRIMARY KEY,
    item_kind    TEXT    NOT NULL CHECK (item_kind IN ('platform', 'subcategory')),
    parent_key   TEXT,                -- subcategory 对应一级 service_domain
    spec_json    TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

-- 7. entities 增量列（v6.1 两级聚合域、SSO 父子依赖、48 平台 2026 专属维度、VoIP 线路与邮件原子建壳）
-- 注：迁移脚本同时在事务内重建 entities.status 约束为唯一 7 态：
--     ('active', 'cooldown', 'appealing', 'banned', 'archived', 'migrated', 'deleted_upstream')
--     并将旧 status IN ('out', 'retired') 迁移为 'archived'；
--     同时重建 entity_edges.relation_type 约束追加 'sso_provider'。
ALTER TABLE entities ADD COLUMN profile_id                TEXT    REFERENCES profiles(id) ON DELETE SET NULL;
ALTER TABLE entities ADD COLUMN service_domain            TEXT    CHECK (service_domain IS NULL OR service_domain IN (
                                                              'workspace', 'commerce', 'media', 'finance', 'social', 'infrastructure'
                                                          ));
ALTER TABLE entities ADD COLUMN service_subcategory       TEXT;
ALTER TABLE entities ADD COLUMN auth_method               TEXT    NOT NULL DEFAULT 'password' CHECK (auth_method IN (
                                                              'password', 'sso', 'phone_otp', 'email_otp', 'passkey'
                                                          ));
ALTER TABLE entities ADD COLUMN auth_provider_account_id  TEXT    REFERENCES entities(id) ON DELETE SET NULL;
ALTER TABLE entities ADD COLUMN original_login_id         TEXT; -- 不可改原始登录名（如 Steam Account Name / GitHub 原始句柄，可入 FTS5）
ALTER TABLE entities ADD COLUMN appeal_cooldown_until     INTEGER;
ALTER TABLE entities ADD COLUMN phone_line_type           TEXT    CHECK (phone_line_type IS NULL OR phone_line_type IN ('physical_sim', 'esim', 'voip'));
ALTER TABLE entities ADD COLUMN account_region            TEXT; -- 如 Apple / Steam 商店锁区（US / JP / CN / HK）
ALTER TABLE entities ADD COLUMN kyc_identity_id           TEXT    REFERENCES entities(id) ON DELETE SET NULL;
ALTER TABLE entities ADD COLUMN platform_uid              TEXT; -- 非密平台 ID（如 AWS 12 位 Account ID / Bilibili UID）
ALTER TABLE entities ADD COLUMN org_workspace_id          TEXT; -- 如 OpenAI Org / Workspace ID
ALTER TABLE entities ADD COLUMN passkey_device            TEXT; -- Passkey 存放设备/同步库描述
ALTER TABLE entities ADD COLUMN needs_credentials         INTEGER NOT NULL DEFAULT 0 CHECK (needs_credentials IN (0, 1)); -- 邮件原子「入库并记账」精简账号壳标记
ALTER TABLE entities ADD COLUMN ext_fields_json           TEXT    NOT NULL DEFAULT '{}';

-- 安全铁律：以下高敏恢复与支付字段严禁建明文列，必须严格隔离存放于 secret_payload_json 内（零入 FTS5）：
--   · backup_codes: Array<{ code: string; used: boolean; used_at?: number }>（GitHub 16 槽 / OpenAI 8 槽）
--   · recovery_key_single: string（Apple 28 位单串密钥 / Steam R 恢复码）
--   · payment_pin: string（支付宝 / 微信 6 位独立支付 PIN）

CREATE INDEX idx_entities_profile_domain ON entities(profile_id, service_domain, deleted_at);
CREATE INDEX idx_entities_sso_provider   ON entities(auth_provider_account_id) WHERE auth_provider_account_id IS NOT NULL;
CREATE INDEX idx_entities_phone_line     ON entities(entity_kind, phone_line_type) WHERE entity_kind = 'phone';

UPDATE vault_settings SET schema_version = 2 WHERE id = 1;
```

### 2.1 FTS5 白名单写入硬规则（v1.2 更新）
* 禁止在 SQL 触发器中盲目索引 `entities.*`；必须由 Rust `Storage::upsert_entity_fts()` 在写入同一事务内**显式拼装 `public_search_text`**。
* 允许拼入 `public_search_text` 的键白名单严格限定为：`["username_display", "original_login_id", "service_domain", "service_subcategory", "platform_uid", "account_region", "card_last4", "issuer", "carrier", "provider", "domain", "notes_public", "email_display"]`。
* 严禁进入 FTS5：`secret_payload_json`（含 `password` / `cvv` / `totp_secret` / **`backup_codes`** / **`recovery_key_single`** / **`payment_pin`**）、`essentials.secret_value_enc` 与 `mail_messages` 原始正文/OTP。

---

## 三、SHA-256 加密冷块二进制信封契约（`.avcb`）

### 3.1 精确字节布局（Little-Endian）
| 偏移量 | 长度（字节） | 字段名 | 约束与语义 |
| :---: | :---: | :--- | :--- |
| `0` | `4` | `magic` | 固定 ASCII `b"AVCB"`（`0x41 0x56 0x43 0x42`） |
| `4` | `2` | `version` | `u16 = 1` |
| `6` | `1` | `blob_kind` | `1 = ssh_key`, `2 = session_json`, `3 = attachment`, `4 = raw_eml`, `5 = mail_cred` |
| `7` | `1` | `compression` | `0 = none`, `1 = zstd (level 3)` |
| `8` | `24` | `nonce` | 24 字节 CSPRNG XChaCha20 随机 Nonce |
| `32` | `8` | `plaintext_len` | `u64` 压缩前明文长度（校验防压缩炸弹，上限 `64 MiB`） |
| `40` | `N + 16` | `aead_payload` | XChaCha20-Poly1305 密文 + 16B Tag；AAD = 头部前 `40` 字节；密钥按 `blob_kind` 取 `k_mailcred`（kind=5）或 `k_coldblob`（其余） |

### 3.2 两阶段原子写与孤儿 GC 状态机
1. **写入**：计算整个 `.avcb` 文件的 `SHA-256` 作为 `cold_blob_id` → 写至 `cold/.tmp_<ulid>` → `file.sync_all()` → 校验哈希 → 原子 `rename` 到 `cold/<id[0..2]>/<id>.avcb` → 事务提交写入 SQLCipher 关系表。
2. **回收站清理（满 30 天）**：
   * 若待删实体 `status == 'banned'` 或在 `appeal_logs` 有风控封禁事件：先提取其所有关联指纹写入 `risk_tombstones`（同一事务）；
   * 删除 `entities` 行与 `entities_fts` 行 → 事务提交 → 异步对关联且无其他引用的冷块执行单次随机覆写并 `unlink`。
3. **启动孤儿 GC**：解锁后后台线程枚举 `cold/*/*.avcb`，对 `mtime` 超过 `24 小时` 且未被 `entities.cold_blob_id`、`mail_channels.cred_cold_blob`、`mail_messages.eml_cold_blob_id` 引用的文件执行安全覆写删除。

---

## 四、确定性算法精确参数与测试向量

### 4.1 习惯公式密码 AST 语法与硬校验
* **允许占位符 Token**：
  * `{prefix}` / `{suffix}`：用户自定义短词（长度 `0–16`）
  * `{site_code:N}`：由 `platform_key` 经 `HMAC-SHA256(k_sqlcipher, platform_key)` 派生的确定性 Base36 字母串前 `N` 位（`N ∈ [2, 6]`）
  * `{sep}`：单分隔符（`-` / `_` / `.`）
  * `{rand_alpha:N}` / `{rand_digits:N}` / `{sym:N}`：CSPRNG 随机大小写字母、数字、安全符号（`!@#$%^&*`）
* **编译期拒绝条件（返回 `validation_failed`（`detail: "WEAK_PATTERN_TEMPLATE"`））**：
  1. 展开后最小长度 `< 12`；
  2. 不含任何 `{site_code:*}` 或 `{rand_*:*}`（全静态模板直接拒）；
  3. 展开后字符类（大写/小写/数字/符号）少于 `3` 类。
* **碰撞重试**：生成后比对 `entities.password_hashes_json` 中全部历史指纹，命中碰撞自动重滚随机段，最多重试 `8` 次。

### 4.2 双轨地址指纹标准测试向量（必须纳入 `cargo test`）
| 语种分支 | 输入样本 A | 输入样本 B | 期望判定 |
| :--- | :--- | :--- | :--- |
| `latin` | `"800 N. King St., Ste 304, Wilmington, DE 19801, US"` | `"800 n king street suite 304 wilmington de 19801 us"` | `fp(A) == fp(B)` |
| `cjk_zh` | `"中國廣東省深圳市南山區科技園南區高新南一道９號"` | `"中国广东省深圳市南山区科技园南区高新南一道9号"` | `fp(A) == fp(B)` |
| `cjk_ja` | `"東京都渋谷区道玄坂１－２－３"` | `"東京都渋谷区道玄坂1丁目2番3号"` | `fp(A) == fp(B)` |
| `fallback` | `"  123 ถนนสุขุมวิท  "` | `"123ถนนสุขุมวิท"` | `fp(A) == fp(B)` |

### 4.3 行为事件默认权重表（用于衰减分 $S$）
| `action_type` | `copy_password` | `copy_totp` | `copy_card` | `copy_cvv` | `copy_secret` | `ssh_sign` | `open_detail` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **权重 $w_i$** | `3.0` | `2.5` | `3.0` | `2.0` | `2.5` | `2.5` | `0.5` |

---

## 五、黑盒验收断言矩阵（v1.2 · 错误码 100% 对齐 `IpcErrorCode` · `DB-01`–`DB-18`）

| 断言编号 | 对齐对抗项 | 确定性黑盒测试断言（`cargo test --workspace` 全绿门禁） |
| :--- | :---: | :--- |
| **`DB-01`** | `ADV-02` | 使用错误密码或篡改 `vault.envelope` 任意 1 字节，打开金库必返回 `crypto_locked`（`detail: INVALID_PASSWORD` / `META_CORRUPTED`），且内存 DEK 保持 `None`。 |
| **`DB-02`** | `ADV-02` | 二进制扫描磁盘 `vault.db` 与 `vault.db-wal`，严禁出现任意已录入的测试邮箱、密码、Wi-Fi 口令或卡号明文 ASCII 字节序列。 |
| **`DB-03`** | `ADV-03` | 插入含密码 `P@ssw0rd!9876`、卡号 `4111222233334444`、TOTP、2FA 恢复码与 Apple 28 位恢复密钥的实体后，查询 `entities_fts` 命中数为 `0`；查询 `title` / `alias_l0` / `original_login_id` / `card_last4` 在 `< 20ms`（1000 实体压测）内准确命中。 |
| **`DB-04`** | `ADV-04` | 将 `status = 'banned'` 账号移入回收站并模拟 30 天到期执行 `purge_expired_trash()`，随后评估该账号曾用卡与地址，`risk_tombstones` 必须命中并返回 $\mathbb{I}_{\text{risk\_prop}} = 1$（梯队 3 朱红阻断）。 |
| **`DB-05`** | `ADV-09` | 模拟冷块写入成功但 SQL 事务强制 `ROLLBACK`，确认数据库零悬空指针；将孤儿冷块 `mtime` 调前 25 小时后触发启动 GC，确认文件被彻底清除。 |
| **`DB-06`** | `M02` | 4 组国际化地址测试向量（Latin / ZH / JA / Fallback）100% 相等；中、日地址分支互不串正则。 |
| **`DB-07`** | `M02` | 传入全静态习惯公式或 10 位短公式，内核直接拒绝返回 `validation_failed`（`detail: WEAK_PATTERN_TEMPLATE`）；合法模板连续生成 100 次均满足长度 $\ge 12$、字符类 $\ge 3$ 且零历史哈希碰撞。 |
| **`DB-08`** | `M02` | 修改 `addresses` 中某条独立地址的街道文本后，检查此前已入库账号的 `registration_snapshot_json`，确认历史快照纹丝不动。 |
| **`DB-09`** | `M02` | 删除含 `[临时]` 资产的未转正 `registration_drafts`，确认无任何实体残留；转正后生成 `is_ephemeral = 1` 实体，常规列表不展示但图谱边与风险传导可检索。 |
| **`DB-10`** | `M02` | 连续输错 5 次主密码后，第 6 次在 `5s` 冷却期内即使输入正确密码也必须拒绝并返回 `rate_limited`（`detail: LOCKOUT_COOLDOWN`）。 |
| **`DB-11`** | `M02` | 执行 `PRAGMA rekey` 主密码轮换后，已有 10 份冷块 `mtime` 与 `SHA-256` 完全不变且新密码可正常解密读取，旧密码与旧 24 词立即失效。 |
| **`DB-12`** | `ADV-09` | 仅保留 `vault.envelope` + `vault.db` + `cold/`，使用 24 词 BIP-39 恢复短语重新解包 DEK 并重设主密码，100% 实体与冷块完整恢复。 |
| **`DB-13`** | `M02 v2.1` | `0002_v6_schema.sql` 迁移无损完成：旧 `status IN ('out','retired')` 全部转为 `archived`；`profiles / essentials / subscriptions / registration_templates / custom_registry_items` 外键与 `amount_minor >= 0` 约束生效；`vault_settings` 3 项生命周期偏好落盘。 |
| **`DB-14`** | `M02 v2.1` | 父账号置为 `banned` 或 `appealing` 时，经 `auth_provider_account_id` / `sso_provider` 关联的全部子账号风险分精准抬升并返回 SSO 传导边。 |
| **`DB-15`** | `M02 v2.1` | 将账号置为 `archived` 或 `deleted_upstream` 后，主目录列表默认不返回该行，但注册台 `checkRegistrationCollisions` 仍 100% 命中其原邮箱/手机并触发阻断。 |
| **`DB-16`** | `M02 v2.1` | 订阅表整数分多币种折算（`USD/CNY/JPY/EUR/HKD`）零浮点误差；自定义汇率覆写即时生效且无任何公网出站请求。 |
| **`DB-17`** | `M02 v2.1` | 选定 `non_voip_phone = true` 平台（Claude）并绑定 `phone_line_type = 'voip'` 手机号，后端风控引擎精准返回阻断项 `voip_phone_blocked`；换选 `physical_sim` 立即放行；`recovery_key_single` 与 `payment_pin` 经 `entities_fts` 检索命中数为 `0`。 |
| **`DB-18`** | `M02 v2.1` | 对未入库账单邮件执行原子「入库并记账」事务后，`entities`（`needs_credentials = 1`）与 `subscriptions` 同步 `+1` 且关联反查立即命中 `1`；执行 Undo 回滚后两者与账本月均支出 100% 精确复原。 |

---

## 六、已实装顺序迁移实录补登（Schema v8 `0008`、Schema v9 `0009` 与 Schema v10 `0010` · 对齐 `89ad826`）

> 按「实证扶正」原则，在 100% 保留前五章 `schema_version = 1..2`（对应代码顺序迁移 `0001_ch02.sql` → `0007_v6_schema.sql`）全部既有 DDL 与 `DB-01`–`DB-18` 的前提下，补登主仓已实装封板的第 8、9、10 步迁移（第 10 步 `0010_r5_trust_foundation.sql` 为 v1.5 实装定稿，精确 DDL 与口径见第七节 7.1）：

### 6.1 `0008_ai_providers_and_traces.sql`（Schema v8 · `SLICE-R4-8` `d9ec4d1` 已封板）
* 新增 4 张纯加性表：`ai_providers`（严禁存明文 API Key，仅持 `credential_entity_id` 指针，覆盖 `ollama_native | openai_compat | anthropic | gemini`、代理模式、日 Token 预算护栏与 `sync_scope`）、`ai_sessions`、`ai_messages`（仅落盘经 Airlock 脱敏后的 `sanitized_body`）与 `ai_traces`（记录 `route_tier`、`outcome`、`cred_sha256_prefix`、`airlock_redacted_count` 与延迟）。

### 6.2 `0009_platform_policies.sql`（Schema v9 · `SLICE-R4-11` `4d79afc` / `02a6d36` 已封板）
* 新增 `platform_policies` STRICT 表，物理分列 `official_fact_json`（仅经防幻觉 `evidence_json` + `published_date` 校验后经 Diff 更新）与 `user_override_json`（用户实测覆写层，官方刷新永不覆盖）。

### 6.3 `0010_r5_trust_foundation.sql`（Schema v10 · Wave R5 `adab542` 已实装封板）
* 纯加性单事务迁移 `schema_version 9 -> 10`，新增 3 张 STRICT 表：`audit_chain_events`、`rejected_proposal_tombstones`、`machine_identities`（DDL、索引与实装口径见 7.1）；`LATEST_SCHEMA_VERSION = 10`。

---

## 七、v1.5 实装定稿（Schema v10）与 Wave R6 冻结预留（Schema v11–v12）

> **状态口径（2026-12-17 · HEAD `89ad826`）**：`Schema v10` 已随 Wave R5 实装封板，`LATEST_SCHEMA_VERSION = 10`；迁移前仍强制触发 30 步快照引擎生成 `PreMigration` 快照。`Schema v11–v12`（7.2 / 7.3 / 7.4）保持 **Wave R6 冻结预留、未实装未启动**，严禁抢跑。全库四层 SSOT 已统一对齐下列 v1.5 实装命名（`audit_chain_events` / `rejected_proposal_tombstones` / `McpSessionBoundary` / `machine_identities`）。

### 7.1 `0010_r5_trust_foundation.sql`（Wave R5 · v1.5 实装定稿 · Schema v10）

```sql
-- 1. audit_chain_events：前后咬合防篡改哈希链审计表（零明文密料）
CREATE TABLE IF NOT EXISTS audit_chain_events (
    seq          INTEGER PRIMARY KEY NOT NULL CHECK (seq >= 1),
    id           TEXT NOT NULL UNIQUE,
    action_kind  TEXT NOT NULL CHECK (length(trim(action_kind)) > 0),
    actor        TEXT NOT NULL CHECK (length(trim(actor)) > 0),
    target_id    TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(summary_json)),
    prev_hash    TEXT NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash   TEXT NOT NULL CHECK (length(entry_hash) = 64),
    occurred_at  INTEGER NOT NULL CHECK (occurred_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_audit_chain_action_time
    ON audit_chain_events (action_kind, occurred_at DESC);

-- 2. rejected_proposal_tombstones：被拒提案不可逆 HMAC 指纹墓碑（零明文、跨同步与改密防回流）
CREATE TABLE IF NOT EXISTS rejected_proposal_tombstones (
    fingerprint_hmac TEXT PRIMARY KEY NOT NULL CHECK (length(fingerprint_hmac) = 64),
    source           TEXT NOT NULL CHECK (length(trim(source)) > 0),
    action           TEXT NOT NULL CHECK (length(trim(action)) > 0),
    rejected_by      TEXT NOT NULL CHECK (length(trim(rejected_by)) > 0),
    rejected_at      INTEGER NOT NULL CHECK (rejected_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_rejected_tombstones_time
    ON rejected_proposal_tombstones (rejected_at DESC);

-- 3. machine_identities：R5-4 非人类身份（NHI）治理台账底座
CREATE TABLE IF NOT EXISTS machine_identities (
    id                   TEXT PRIMARY KEY NOT NULL,
    owner_entity_id      TEXT REFERENCES entities(id) ON DELETE SET NULL,
    display_name         TEXT NOT NULL CHECK (length(trim(display_name)) > 0),
    issuer               TEXT NOT NULL CHECK (length(trim(issuer)) > 0),
    credential_kind      TEXT NOT NULL
                         CHECK (credential_kind IN ('api_key', 'service_account', 'oauth_app', 'ssh_deploy_key', 'webhook_secret', 'mcp_token', 'other')),
    declared_scopes_json TEXT NOT NULL DEFAULT '[]'
                         CHECK (json_valid(declared_scopes_json) AND json_type(declared_scopes_json) = 'array'),
    observed_scopes_json TEXT NOT NULL DEFAULT '[]'
                         CHECK (json_valid(observed_scopes_json) AND json_type(observed_scopes_json) = 'array'),
    status               TEXT NOT NULL DEFAULT 'active'
                         CHECK (status IN ('active', 'expiring', 'drifted', 'revoked', 'archived')),
    expires_at           INTEGER,
    last_observed_at     INTEGER,
    created_at           INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at           INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_machine_identities_owner
    ON machine_identities (owner_entity_id, status);
```

**实装口径（以代码为准）**：
- **迁移注册**：真实文件为 `src-tauri/src/core/storage/migrations/0010_r5_trust_foundation.sql`；`sqlcipher/migrations.rs` 以 `MIGRATION_0010_R5_TRUST_FOUNDATION` 注册 `apply_migration_0010`，`pub const LATEST_SCHEMA_VERSION: i64 = 10;`（`sqlcipher/migrations.rs:14`）。
- **哈希链审计**：`core::audit_chain::{compute_entry_hash, append_audit_event, execute_with_audit_before_destroy, verify_audit_chain, list_audit_chain_events}` 操作 `audit_chain_events`；`prev_hash`/`entry_hash` 均为 64-hex（SHA-256），`seq` 严格递增前后咬合；每次开库自动全链校验，异常经 `vault://audit-integrity-alert` 推送 `AuditIntegrityAlertDto`；高敏销毁/墓碑写入遵循「先落盘审计回执、后执行销毁」。
- **被拒提案防回流**：`core::staging::create_staging_proposal_with_tombstone` 调 `core::audit_chain::{compute_proposal_tombstone_hmac, record_rejected_proposal_tombstone, is_proposal_tombstoned}`；`fingerprint_hmac` 为 HMAC-SHA256（密钥由 DEK 派生的 `pwd_hmac` 域提供，仅存 64-hex 指纹、零明文，跨同步与主口令轮换稳定命中）；命中即返回 `conflict`（detail `PROPOSAL_TOMBSTONED`）。
- **会话强隔离**：实装类型为 `McpSessionBoundary { bound_profile_id, bound_project_scope }`（`src-tauri/src/core/mcp_server/mod.rs`），由 `vault_mcp_bind_client_boundary` 经 `bind_client_session_boundary` 绑定并持久化白名单快照；工具执行与 FTS5 降级检索复用同一作用域过滤谓词，调用方自填跨档案参数被忽略/拦截。
- **NHI 台账**：`machine_identities` 由 `core::audit_chain::{upsert_machine_identity, list_machine_identities}` 与 `core::nhi` 读写（`credential_kind` 含 `api_key`/`service_account`/`oauth_app`/`ssh_deploy_key`/`webhook_secret`/`mcp_token`/`other`，`status` 含 `active`/`expiring`/`drifted`/`revoked`/`archived`）；R5-3 配置接管自动登记机器身份，R5-4 体检与轮换以本表为唯一台账。

### 7.2 `0011_passkeys_and_spend_guard.sql`（Wave R6 · 冻结预留 · 未实装未启动 · Schema v11）
```sql
-- 1. 原生 FIDO2/WebAuthn Passkey 非敏元数据表（私钥严格落 .avcb blob_kind = 6，零入 FTS5）
CREATE TABLE IF NOT EXISTS passkeys (
    id                  TEXT    PRIMARY KEY NOT NULL,
    entity_id           TEXT    REFERENCES entities(id) ON DELETE CASCADE,
    credential_id_b64u  TEXT    NOT NULL UNIQUE,
    rp_id               TEXT    NOT NULL,
    rp_name             TEXT    NOT NULL DEFAULT '',
    user_handle_b64u    TEXT    NOT NULL,
    user_name           TEXT    NOT NULL DEFAULT '',
    cose_alg            INTEGER NOT NULL CHECK (cose_alg IN (-7, -8)), -- -7=ES256, -8=EdDSA
    sign_count          INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    backup_eligible     INTEGER NOT NULL DEFAULT 1 CHECK (backup_eligible IN (0, 1)),
    backup_state        INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
    aaguid              TEXT    NOT NULL DEFAULT '',
    private_key_blob_id TEXT    NOT NULL, -- 指向 .avcb (blob_kind = 6)
    last_used_at        INTEGER,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_passkeys_rp_id ON passkeys(rp_id, entity_id);

-- 2. Agentic Spend Guard 事前消费限额与幂等防重放台账
CREATE TABLE IF NOT EXISTS spend_requests (
    id                  TEXT    PRIMARY KEY NOT NULL,
    idempotency_key     TEXT    NOT NULL UNIQUE,
    actor_id            TEXT    NOT NULL,
    payment_entity_id   TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    merchant_name       TEXT    NOT NULL,
    merchant_origin     TEXT    NOT NULL,
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT    NOT NULL,
    recurring_interval  TEXT,
    execution_mode      TEXT    NOT NULL CHECK (execution_mode IN ('spt_token', 'virtual_card', 'browser_autofill')),
    status              TEXT    NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'consumed')),
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    resolved_at         INTEGER
) STRICT;
```

### 7.3 `0012_share_travel_and_vc_wallet.sql`（Wave R6 · 冻结预留 · 未实装未启动 · Schema v12）
```sql
-- 1. 家庭受控共享分组与行程模式标记扩展
ALTER TABLE groups ADD COLUMN travel_safe     INTEGER NOT NULL DEFAULT 0 CHECK (travel_safe IN (0, 1));
ALTER TABLE groups ADD COLUMN share_group_id  TEXT; -- 非空表示受 HKDF 域 5 (av.v1.share_group) 独立加密共享组

-- 2. 延时应急访问与 Shamir 分片元数据（不存分片明文）
CREATE TABLE IF NOT EXISTS emergency_policies (
    id                    TEXT    PRIMARY KEY NOT NULL,
    policy_kind           TEXT    NOT NULL CHECK (policy_kind IN ('shamir_m_of_n', 'dead_mans_switch')),
    threshold_m           INTEGER,
    total_shares_n        INTEGER,
    waiting_days          INTEGER,
    target_scope_json     TEXT    NOT NULL DEFAULT '{}',
    contact_pubkey_b64    TEXT,
    status                TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_release', 'revoked')),
    updated_at            INTEGER NOT NULL
) STRICT;

-- 3. 可验证数字身份凭证容器（SD-JWT VC / ISO 18013-5 mdoc，原始载荷与绑定私钥入 .avcb blob_kind = 7）
CREATE TABLE IF NOT EXISTS verifiable_credentials (
    id                      TEXT    PRIMARY KEY NOT NULL,
    profile_id              TEXT    REFERENCES profiles(id) ON DELETE SET NULL,
    format                  TEXT    NOT NULL CHECK (format IN ('sd_jwt_vc', 'iso_mdoc')),
    issuer_did              TEXT    NOT NULL,
    credential_type         TEXT    NOT NULL,
    disclosable_claims_json TEXT    NOT NULL DEFAULT '[]', -- 仅存字段名清单，绝不存明文属性值
    payload_cold_blob_id    TEXT    NOT NULL,              -- 指向 .avcb (blob_kind = 7, HKDF 域 6 av.v1.vc_wallet)
    issued_at               INTEGER NOT NULL,
    expires_at              INTEGER,
    revoked                 INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    updated_at              INTEGER NOT NULL
) STRICT;
```

### 7.4 `.avcb` 冷块 `blob_kind` 与 `vault.envelope` v3 扩展登记（Wave R6 冻结预留）
* **（Wave R6 冻结预留，未实装）`.avcb` `blob_kind` 增量枚举**：保留 `1..5` 不变，新增 `6 = passkey_private_key`（使用 `k_coldblob`）、`7 = vc_signed_payload`（使用 `k_vc_wallet = HKDF-SHA256(DEK, "av.v1.vc_wallet")`）。
* **（Wave R6 冻结预留，未实装）`vault.envelope` v3**：保留 `format_version = 1/2` 100% 向后兼容；`format_version = 3` 新增定长 4 槽 `key_slots[]`（支撑不可区分 Duress 诱饵槽，空闲槽 CSPRNG 填充）与 `kem_alg: "x25519-mlkem768"` Hybrid PQC 混合封装预留头。

### 7.5 黑盒验收断言矩阵（`DB-19`–`DB-21` 已实装定稿；`DB-22`–`DB-24` 仅 Wave R6 冻结预留）
| 断言编号 | 对齐对抗项 | 确定性黑盒测试断言（v1.5 已实装定稿；Wave R6 行仅冻结预留） |
| :--- | :---: | :--- |
| **`DB-19`** | `ADV-14` | **（v1.5 实装定稿）** 篡改 `audit_chain_events` 任意历史行或删除末尾行后重新开库，`verify_audit_chain` 立即报错阻断并触发 `vault://audit-integrity-alert`；「先落盘后销毁」审计回执写入失败时主删除回调不执行/事务回滚。 |
| **`DB-20`** | `ADV-14` | **（v1.5 实装定稿）** 拒绝一条提案写入 `rejected_proposal_tombstones` 后，再次通过自动提取或 `vault.stage`/提案创建入口提交相同归一化值，写闸命中 `fingerprint_hmac` 返回 `conflict`（`PROPOSAL_TOMBSTONED`）；主口令轮换与多端同步后由 DEK 派生 `pwd_hmac` 计算的 HMAC 仍命中历史墓碑。 |
| **`DB-21`** | `ADV-14` | **（v1.5 实装定稿）** 对 MCP 客户端绑定 `McpSessionBoundary { bound_profile_id, bound_project_scope }` 后，故意传参查询其他档案或触发 FTS5 降级检索路径，返回集合严格不含越权档案任何行，且调用方自填作用域参数被忽略/拦截。 |
| **`DB-22`** | `ADV-13` | **（Wave R6 冻结预留，未实装）**  导入标准 FIDO CXF v1.0 包（含 Passkey + 密码 + TOTP）后导出再比对 100% 无损；Passkey 私钥入 `blob_kind = 6` 且 `entities_fts` 命中数为 `0`；畸形 CXF 包 100% 单事务回滚。 |
| **`DB-23`** | `ADV-15` | **（Wave R6 冻结预留，未实装）**  启用与未启用 Duress 槽生成的 `vault.envelope` v3 字节长度完全相等；开启 Travel Mode 后扫描本地 `.db`/`.wal`/`cold/` 零非安全组明文或指针残留。 |
| **`DB-24`** | `ADV-16` | **（Wave R6 冻结预留，未实装）**  提交超单笔/日累计限额、跨商户域名或重复 `idempotency_key` 的 `spend_requests` 均硬拒；合法请求通过后 `audit_chain` 同步追加哈希链记录且无明文 PAN/CVV 落盘。 |
---

## 八、v2.5.0-rc1 实装扶正（Schema v12）与 v3.0 密码学/取证加固契约（v1.3 增量）

> **实证扶正口径（对齐 `master @ aa43f40` / `v2.5.0-rc1`）**：`LATEST_SCHEMA_VERSION` 已由 `10` 正式演进并实装封板至 **`12`**（`0011_passkeys_and_http_acl.sql` 与 `0012_share_travel_spend_guard.sql`）；第七节 7.2/7.3 中「冻结预留」标注与早期 `iso_mdoc` / `spt_token` 发卡端设想已按精实版 Wave R6 裁剪决议扶正——**砍除自建 Stripe SPT 发卡端与 eIDAS 2.0 / ISO mdoc 官方认证钱包栈**，仅保留轨 B（伴生扩展盯防直填 + 自动入账）与纯本地证件隐私工具箱（EXIF 擦除 / 斜向水印 / 只读 SD-JWT 解码）。

### 8.1 实装迁移表与列口径扶正（Schema v11–v12）
1. **`0011_passkeys_and_http_acl.sql`（Schema v11 · 已实装）**：
   - 落地 `passkeys` 表（私钥冷块 `.avcb blob_kind = 6`，零入 FTS5；写入即锁死 `backup_eligible` / `backup_state` 语义）；
   - 落地 `http_acl_rules`（细粒度 `exec.http` 授权表：`allowed_methods` 默认 `["GET","HEAD"]`、`allowed_path_prefixes`、`approval_mode`），替代早期无条件全方法放行。
2. **`0012_share_travel_spend_guard.sql`（Schema v12 · 已实装）**：
   - 落地 `groups.travel_safe` / `groups.share_group_id`、`emergency_policies`（GF(256) Shamir M-of-N）、`spend_requests`（聚焦轨 B `browser_autofill` 限额审批与幂等防重放）及本地证件/只读 SD-JWT 元数据。
   - **前向兼容铁律**：`import/cxf.rs` 必须遵守 FIDO CXF v1.0 Errata（2026-03-09）前向兼容规则——忽略未知扩展字段与未知枚举值，严格区分 CDDL 必填空数组与选填省略数组；预留 W3C WebAuthn Level 3 `prf` 扩展槽位。

### 8.2 四项刚性密码学与取证加固（P0/P1 必落）
1. **Travel Mode WAL 物理归零序列（补强 `DB-23` / `ADV-15`）**：
   - 开启 Travel Mode 物理清除非 `travel_safe` 分组时，必须在单事务删行后依次执行：`VACUUM;` → `PRAGMA wal_checkpoint(TRUNCATE);` → 校验磁盘 `vault.db-wal` 文件长度 `== 0` → 同步广播通知伴生扩展清空内存缓存；
   - 严禁仅执行 `DELETE` 或忽略 `TRUNCATE` 检查点。
2. **Shamir GF(256) 恒定时间与分片完整性校验（补强 `ADV-09`）**：
   - `crates/anchor-crypto` 中的 GF(256) 乘法严禁使用内存查表法，必须使用无分支位元切片（bitsliced）恒定时间实现；
   - 参照 SLIP-0039 在多项式保留评估点嵌入 4 字节 `HMAC-SHA256` 摘要，重组时校验不通过直接返回 `validation_failed (detail: SHAMIR_SHARE_INTEGRITY_FAILED)`，杜绝静默还原错误 DEK。
3. **Hybrid PQC 标准化槽位（对齐 IETF X-Wing）**：
   - 静态对称主库 `vault.envelope` 保持 `XChaCha20-Poly1305` 不做破坏性重造；
   - 家庭共享 `ShareGroupKey` 非对称分发层 `kem_alg` 锁定为标准 **`xwing-mlkem768-x25519`**（IETF `draft-connolly-cfrg-xwing-kem`：pk `1,216 B` / ct `1,120 B` / seed `32 B` / SHA3-256 组合器），严禁自造非标哈希拼接。
4. **数据库层只读硬隔离（防 `CVE-2026-61788`）**：
   - 凡标记为只读的 MCP 会话或离线诊断只读连接，必须经由独立只读连接池获取并在首句执行 `PRAGMA query_only = ON;`，严禁仅在应用层做语句关键字过滤。

### 8.3 本地扩展留口与三大中层引擎边界（不扣死架构）
- **纯 Rust 抽核边界（P1）**：加密原语下沉 `crates/anchor-crypto`、存储/风控/治理/暂存下沉 `crates/anchor-core`（零 Tauri/UI 依赖），供桌面端、独立 `crates/anchor-mcp-bridge` 与 `crates/anchor-mobile-ffi` 共享同一源码真源。
- **唯一标准入库暂存管线（Canonical Staging Pipeline）**：6 条外部入口（导入精灵 / `⌘V` 粘贴 / 邮件账单 / 白名单扫描 / Coding Shield / MCP `vault.stage`）强制统一经 `IngestSource → Normalize → TombstoneFilter(rejected_proposal_tombstones) → IdempotencyCheck(request_key + expected_etag) → StagingProposal → AtomicCommit + AuditChain`，物理杜绝任一入口绕过墓碑或审计链。
- **开放算法与字段留口**：`kdf`、`kem_alg`、只读 SD-JWT `typ`（当前严检 `dc+sd-jwt`、硬拒 `alg: "none"` 与重复 `_sd`）均采用可注册 Trait / 枚举分发，新增算法或扩展字段严禁破坏既有二进制头与旧版读取。

### 8.4 新增黑盒验收断言（`DB-25`–`DB-27`）
| 断言编号 | 对齐对抗项 | 确定性黑盒测试断言 |
| :--- | :---: | :--- |
| **`DB-25`** | `ADV-15` | 执行 Travel Mode 清除后，`vault.db-wal` 磁盘字节数严格等于 `0`，二进制扫描 `vault.db` 与 `cold/` 零非安全组残留。 |
| **`DB-26`** | `ADV-09` | 篡改任意 1 份 Shamir 分片中任意 1 比特，重组必返回 `validation_failed (SHAMIR_SHARE_INTEGRITY_FAILED)` 且绝不吐出伪 DEK。 |
| **`DB-27`** | `ADV-14` | 在只读 MCP 会话连接上尝试执行任何 `INSERT/UPDATE/DELETE` 均由 SQLCipher 内核层 `PRAGMA query_only = ON` 直接阻断。 |

---
<!-- IC_M02_V14_DELTA -->
### 8.5 v2.5.1 实装校准与 GA 门禁定标（v1.4 增量 · `master @ 87121ef` · `RD-20261223-01`）
- **`DB-27` 已实装合流（`WO-P0-02` @ `f38fa9d`）**：`sqlcipher/mod.rs` 只读连接首句强制执行 `PRAGMA query_only = ON;` 并回读验真，全量只读路径（除 `policy_engine::ensure_baseline_seeded` 两处已知读时写表点状例外）均由 SQLCipher 引擎层硬阻断写操作；同步记账 2 项非阻断 P2 微债（前移 `ensure_baseline_seeded` 至开库/迁移期清除剩余例外、`rekey()` 同步重建 `readonly_twin` 与 `OnceLock` 改为可重试 `Mutex<Option<Connection>>`）。
- **`DB-25` 与 `DB-26` 锁死为 `v2.5.0` GA 必过门禁**：GA 公开发版前必须完成 Travel Mode `VACUUM` → `PRAGMA wal_checkpoint(TRUNCATE)` → `.db-wal == 0` 断言 + 扩展侧 `<= 300 B` 缓存清零，以及无分支恒定时间 GF(256) + SLIP-0039 4B HMAC 重组校验（趁公开发版前零历史分片兼容包袱一次定型）。

---
<!-- IC_M02_V15_DELTA -->
### 8.6 v2.5.2 GA 前置双轨止血与零迁移持久化契约（v1.5 增量 · `master @ f762cf1` · `RD-20261224-01`）
- **`DB-25` / `DB-26` 已实装合流（`806eca1`）**：Travel Mode `VACUUM` + `PRAGMA wal_checkpoint(TRUNCATE)` + `.db-wal == 0` 与无分支恒定时间 GF(256) + SLIP-0039 4B `HMAC-SHA256`、IETF `X-Wing` 槽位均已随 Wave GA-1/GA-2 合入 `master`，全仓回归基线升至 `809 passed / 0 failed / 1 ignored`。
- **`WO-GA-S0-01` 零 Schema 迁移硬约束**：修补桌面端 `commands/v6.rs`（`vault_quick_add_account` / `vault_upsert_essential` / `vault_upsert_subscription` / `vault_update_entity_field` / `vault_upsert_profile`）写入丢字段时，**严禁升至 Schema v13 或新建 `0013_*.sql`**；全部新增请求字段必须声明 `#[serde(default, skip_serializing_if = "Option::is_none")]`（保证既有 809 项测试 JSON 反序列化 100% 兼容）并复用加密 `entities.attributes` 与既有 `essentials`/`subscriptions`/`profiles` 表列，密码/TOTP/CVV/备份码严禁进入 FTS5 索引。
- **新增黑盒验收断言 `DB-28`（GA 阻断必过）**：真实 SQLCipher 加密库执行 `create/unlock` → 全字段新建账号/日用凭据/订阅 → 定向修改登录名与密码（断言 `history_written == true`）→ `lock` → 重新 `unlock` → 全部回读断言 100% 与写入一致且 FTS5 索引表零密码/TOTP 明文残留（落位 `src-tauri/tests/ga_s0_01_roundtrip_persistence.rs`）。

---
<!-- IC_M02_V16_DELTA -->
### 8.7 v2.5.3 冷热分离硬规、审计算尾锚与 X-Wing 闭环（v1.6 增量 · `master == origin/master @ 7e03dc6` · `RD-20261224-02`）
- **`S1` `commands/v6.rs` 密料冷热分离铁律（`WO-GA-S0-01` 阻塞红线）**：修补 `commands/v6.rs` 全字段落盘时，严禁将密码、TOTP Secret、完整卡号/CVV 或备份码以明文 JSON 直落 `entities.attributes_json`；所有高敏密料必须走 `session.cold_store` 落 `.avcb` 冷块并在 `attributes_json` 仅存冷块引用指针，同时严守 `LATEST_SCHEMA_VERSION = 12` 与 `entities_fts` 零密料。
- **`N2` `share_group.rs` X-Wing 主槽位解封闭环（`WO-GA-S0-00`）**：`validate_envelope_header()` 必须匹配 `KEM_ALG_XWING_MLKEM768_X25519` 并对携带的 `pqc_kem_ciphertext_b64` 校验 `XWING_CT_LEN = 1120 B`，补全主槽位 `wrap -> unwrap` 往返单测。
- **`N3` `audit_chain.rs` `_meta` 尾锚防截断（`WO-GA-S0-00` · 落实 `DB-19`）**：`append_audit_event()` 同事务更新 `_meta` 尾锚（`seq` + `entry_hash`）；`verify_audit_chain()` 保持纯只读不写 `_meta` 且对无尾锚历史库平滑兼容，一旦尾锚存在且表被清空或尾行回退即返回 `status = "broken"`, `reason_code = "tail_truncated"` 并经开库总线推送 `vault://audit-integrity-alert`（新增删尾行与清空表双单测）。
- **`S2` `vault_set_masking_mode` 锁屏保护与 `_meta` 持久化（`WO-GA-S0-00`）**：锁屏态禁止将 `V6MaskingMode` 放宽为 `Balanced`/`Off`（仅允许收紧至 `Full`），偏好同步落 `_meta`（零 Schema 迁移）。

---
<!-- IC_M02_V17_DELTA -->
### 8.8 v2.6.0 `essentials` 冷块、JPY 幂等迁移、12 币种核销与真锚点校验（v1.7 增量 · `master == origin/master @ 206e2e2` · `RD-20261229-01`）
- **零 DDL 升级守恒 `LATEST_SCHEMA_VERSION = 12`**：全部 Wave V26 与 `FIX-A/B` 变更未引入 `0013_*.sql`；历史 `JPY` 最小单位统一通过 `_meta('iso4217_jpy_minor_v1')` 单次幂等迁移标记完成，零破坏既有库。
- **`essentials` 冷块契约（`WO-GA-S0-06`）**：`essentials.secret_value_enc` 统一采用 `cold:<64-hex>` 冷块指针落 `.avcb`，并正式纳入 `collect_live_cold_blob_ids()` GC 根集防误回收。
- **`spend_reconciliation_bills` 12 币种单事务核销与离线解析（`WO-V26-01B` / `04` / `FIX-B`）**：`RECONCILE_SUBSCRIPTION_CURRENCIES` 覆盖全量 12 币种并按 ISO-4217 `minor_digits` 校验；`statement_import.rs` 支持 OFX 与多币种符号/表头 CSV 解析，禁止无币种静默回退 `CNY`；邮件「入库并记账」由后端单事务原子落库，Undo 后 DB 与 UI 订阅零残留。
- **Travel Mode 真实备选锚点与 Shamir 纸卡（`WO-AUDIT-V26-FIX-A`）**：`travel_mode.rs::verify_backup_anchor_registered` 前置校验 `snapshot_records.db_sha256`（`lower(trim(...))`）或 `_meta.last_avbackup_sha256`，未命中 Fail-Closed 返回 `ValidationFailed` / `TRAVEL_BACKUP_ANCHOR_UNVERIFIED`；Shamir 完整支持纸卡与 Base64 还原。
- **离线导入与口令引擎硬化挂账（`v2.6.1`）**：`password_strength.rs` 已修正 `has_repeat` 强密误判（`897/0/2` 复绿）；`import/kdbx.rs` 不可信文件 KDF 轮数/内存硬上限与 header HMAC 前置（`AUD-V26-34`）、`commands/import.rs` `probe`/`preview` 前置锁校（`AUD-V26-36`）及双端 64 KiB Bloom 统一（`AUD-V26-37/38`）挂账 `v2.6.1`。
