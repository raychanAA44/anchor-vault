-- CH-02 v6.1 迁移（schema_version 6 → 7）：纯加性，单事务执行。
-- 不 DROP、不重建 entities / entity_edges / entities_fts 及其 3 个触发器；
-- entities.status 旧 CHECK 原样保留（normal/expiring/appealing/banned/risk_hold/archived）。
-- 引用完整性：SQLite 的 ALTER TABLE ADD COLUMN 不支持 REFERENCES，
-- entities.auth_provider_account_id 不建 FK，由 Rust 层维护对 entities(id) 的引用完整性，
-- 并建部分索引 idx_entities_sso_provider 支撑 SSO 单真源（一个账号只能有一个权威 provider 账号）。
-- 高敏字段（essentials.secret_value_enc、backup_codes、recovery_key_single、payment_pin）
-- 一律不进 FTS5；entities_fts 及其触发器保持 0001_ch02.sql 原样，不增列不重建。
-- 本文件不生成任何 .avcb 加密容器。

CREATE TABLE IF NOT EXISTS profiles (
    id                TEXT PRIMARY KEY NOT NULL,
    name              TEXT NOT NULL,
    is_default        INTEGER NOT NULL DEFAULT 0,
    default_currency  TEXT NOT NULL DEFAULT 'CNY'
                      CHECK (default_currency IN ('CNY', 'USD', 'JPY', 'EUR', 'HKD')),
    accent_color      TEXT,
    ext_fields_json   TEXT NOT NULL DEFAULT '{}',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    deleted_at        TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS essentials (
    id               TEXT PRIMARY KEY NOT NULL,
    profile_id       TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN ('wifi', 'device', 'pin', 'router')),
    label            TEXT NOT NULL,
    secret_value_enc TEXT,
    pinned_home      INTEGER NOT NULL DEFAULT 0,
    ssid             TEXT,
    wifi_security    TEXT,
    wifi_hidden      INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE IF NOT EXISTS subscriptions (
    id                TEXT PRIMARY KEY NOT NULL,
    account_id        TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    payment_method_id TEXT REFERENCES entities(id) ON DELETE SET NULL,
    cycle             TEXT NOT NULL CHECK (cycle IN ('monthly', 'quarterly', 'yearly', 'one_time')),
    amount_minor      INTEGER NOT NULL DEFAULT 0 CHECK (amount_minor >= 0),
    currency          TEXT NOT NULL DEFAULT 'CNY',
    next_renewal_at   TEXT,
    auto_renew        INTEGER NOT NULL DEFAULT 1,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'trial', 'paused', 'canceled')),
    source_mail_id    TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS registration_templates (
    id                   TEXT PRIMARY KEY NOT NULL,
    name                 TEXT NOT NULL,
    profile_id           TEXT,
    enabled_fields_json  TEXT NOT NULL DEFAULT '[]',
    preset_bindings_json TEXT NOT NULL DEFAULT '{}',
    source_account_id    TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS custom_registry_items (
    id          TEXT PRIMARY KEY NOT NULL,
    item_kind   TEXT NOT NULL CHECK (item_kind IN ('platform', 'subcategory')),
    parent_key  TEXT NOT NULL,
    spec_json   TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE IF NOT EXISTS vault_settings (
    id                     INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version         INTEGER NOT NULL DEFAULT 7,
    masking_mode           TEXT NOT NULL DEFAULT 'head_tail'
                           CHECK (masking_mode IN ('head_tail', 'head_only', 'full')),
    active_profile_id      TEXT NOT NULL DEFAULT 'all',
    custom_fx_rates_json   TEXT NOT NULL DEFAULT '{}',
    close_action           TEXT NOT NULL DEFAULT 'tray'
                           CHECK (close_action IN ('tray', 'lock_quit')),
    background_blur_shield INTEGER NOT NULL DEFAULT 1,
    lock_on_minimize       INTEGER NOT NULL DEFAULT 0
) STRICT;

INSERT OR IGNORE INTO vault_settings (id) VALUES (1);

-- entities 扩展列：全部带默认值；NOT NULL 列必带非 NULL 默认。
ALTER TABLE entities ADD COLUMN profile_id TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN service_domain TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN service_subcategory TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN auth_method TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN auth_provider_account_id TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN original_login_id TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN appeal_cooldown_until TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN phone_line_type TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN account_region TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN kyc_identity_id TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN platform_uid TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN org_workspace_id TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN passkey_device TEXT DEFAULT NULL;
ALTER TABLE entities ADD COLUMN needs_credentials INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entities ADD COLUMN ext_fields_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE entities ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT 'active'
    CHECK (lifecycle_status IN
        ('active', 'cooldown', 'appealing', 'banned', 'archived', 'migrated', 'deleted_upstream'));

-- 旧 status → lifecycle_status 无损回填（旧列一字节未改）。
UPDATE entities
SET lifecycle_status = CASE
    WHEN status = 'normal'                       THEN 'active'
    WHEN status IN ('expiring', 'risk_hold')     THEN 'cooldown'
    WHEN status IN ('appealing', 'banned', 'archived') THEN status
    ELSE 'active'
END;

-- SSO 单真源查询索引；引用完整性由 Rust 层维护（见文件头注释）。
CREATE INDEX IF NOT EXISTS idx_entities_sso_provider
    ON entities (auth_provider_account_id)
    WHERE auth_provider_account_id IS NOT NULL;
