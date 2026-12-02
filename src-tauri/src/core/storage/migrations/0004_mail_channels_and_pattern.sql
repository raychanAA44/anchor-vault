-- CH-02 v4 迁移（Phase 2A）：mail_channels 单一通道真源 + mail_messages 安全扩展与 FTS5 同步 + 密码习惯公式/抗撞库指纹表。
-- 0001_ch02.sql / 0002_staging.sql / 0003_monotonic_version_audit.sql 保持冻结只读。

CREATE TABLE mail_channels (
    id                  TEXT PRIMARY KEY NOT NULL,
    mailbox_entity_id   TEXT NOT NULL UNIQUE REFERENCES entities(id) ON DELETE CASCADE,
    protocol            TEXT NOT NULL CHECK (protocol IN ('imap_readonly', 'proton_bridge', 'eml_import')),
    host                TEXT CHECK (host IS NULL OR length(trim(host)) > 0),
    port                INTEGER CHECK (port IS NULL OR (port BETWEEN 1 AND 65535)),
    tls_mode            TEXT NOT NULL DEFAULT 'implicit_tls' CHECK (tls_mode IN ('implicit_tls', 'starttls', 'none')),
    username            TEXT,
    credential_ref_json TEXT CHECK (
                            credential_ref_json IS NULL
                            OR (json_valid(credential_ref_json) AND json_type(credential_ref_json) = 'object')
                        ),
    proxy_node_id       TEXT REFERENCES entities(id) ON DELETE SET NULL,
    folder              TEXT NOT NULL DEFAULT 'INBOX' CHECK (length(trim(folder)) > 0),
    uidvalidity         INTEGER CHECK (uidvalidity IS NULL OR uidvalidity >= 0),
    last_uid            INTEGER NOT NULL DEFAULT 0 CHECK (last_uid >= 0),
    sync_status         TEXT NOT NULL DEFAULT 'idle' CHECK (sync_status IN ('idle', 'syncing', 'ok', 'error', 'disabled')),
    last_sync_at        INTEGER CHECK (last_sync_at IS NULL OR last_sync_at >= 0),
    last_error          TEXT,
    cache_days          INTEGER NOT NULL DEFAULT 30 CHECK (cache_days IN (0, 30, 90)),
    channel_version     INTEGER NOT NULL DEFAULT 1 CHECK (channel_version >= 1),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE INDEX idx_mail_channels_proxy ON mail_channels (proxy_node_id);
CREATE INDEX idx_mail_channels_status ON mail_channels (sync_status);

-- 将历史内嵌于 entities(email).attributes_json.mail_channel 的通道配置回填到唯一真源 mail_channels，
-- 并在回填后移除实体 JSON 内嵌副本，避免实体编辑越权覆盖通道状态。
INSERT INTO mail_channels (
    id,
    mailbox_entity_id,
    protocol,
    host,
    port,
    tls_mode,
    username,
    credential_ref_json,
    proxy_node_id,
    folder,
    uidvalidity,
    last_uid,
    sync_status,
    last_sync_at,
    last_error,
    cache_days,
    channel_version,
    created_at,
    updated_at
)
SELECT
    'mch_' || id,
    id,
    CASE json_extract(attributes_json, '$.mail_channel.protocol')
        WHEN 'imap' THEN 'imap_readonly'
        ELSE 'eml_import'
    END,
    NULL,
    NULL,
    CASE
        WHEN json_extract(attributes_json, '$.mail_channel.protocol') = 'imap' THEN 'implicit_tls'
        ELSE 'none'
    END,
    json_extract(attributes_json, '$.address'),
    CASE
        WHEN json_type(attributes_json, '$.mail_channel.credential_ref') = 'object'
            THEN json_extract(attributes_json, '$.mail_channel.credential_ref')
        ELSE NULL
    END,
    CASE
        WHEN EXISTS (
            SELECT 1 FROM entities p
            WHERE p.id = json_extract(entities.attributes_json, '$.mail_channel.proxy_node_id')
        ) THEN json_extract(entities.attributes_json, '$.mail_channel.proxy_node_id')
        ELSE NULL
    END,
    'INBOX',
    NULL,
    0,
    CASE json_extract(attributes_json, '$.mail_channel.online_status')
        WHEN 'online' THEN 'ok'
        WHEN 'auth_failed' THEN 'error'
        WHEN 'offline' THEN 'error'
        WHEN 'disabled' THEN 'disabled'
        ELSE 'idle'
    END,
    json_extract(attributes_json, '$.mail_channel.last_sync_at'),
    CASE
        WHEN json_extract(attributes_json, '$.mail_channel.protocol') <> 'imap'
            THEN 'legacy_protocol:' || COALESCE(json_extract(attributes_json, '$.mail_channel.protocol'), 'unknown')
        ELSE NULL
    END,
    30,
    1,
    created_at,
    updated_at
FROM entities
WHERE entity_type = 'email'
  AND json_valid(attributes_json)
  AND json_type(attributes_json, '$.mail_channel') = 'object'
  AND COALESCE(json_extract(attributes_json, '$.mail_channel.protocol'), 'none') <> 'none';

UPDATE entities
SET attributes_json = json_remove(attributes_json, '$.mail_channel')
WHERE entity_type = 'email'
  AND json_valid(attributes_json)
  AND json_extract(attributes_json, '$.mail_channel') IS NOT NULL;

-- 扩展 mail_messages 通道/UID 去重/净化视图与软删列。
ALTER TABLE mail_messages ADD COLUMN channel_id TEXT REFERENCES mail_channels(id) ON DELETE SET NULL;
ALTER TABLE mail_messages ADD COLUMN uidvalidity INTEGER CHECK (uidvalidity IS NULL OR uidvalidity >= 0);
ALTER TABLE mail_messages ADD COLUMN uid INTEGER CHECK (uid IS NULL OR uid >= 0);
ALTER TABLE mail_messages ADD COLUMN sanitized_html_ref_json TEXT CHECK (
    sanitized_html_ref_json IS NULL
    OR (json_valid(sanitized_html_ref_json) AND json_type(sanitized_html_ref_json) = 'object')
);
ALTER TABLE mail_messages ADD COLUMN blocked_resource_count INTEGER NOT NULL DEFAULT 0 CHECK (blocked_resource_count >= 0);
ALTER TABLE mail_messages ADD COLUMN deleted_at INTEGER CHECK (deleted_at IS NULL OR deleted_at >= 0);

CREATE UNIQUE INDEX idx_mail_channel_uid
    ON mail_messages (channel_id, folder, uidvalidity, uid)
    WHERE channel_id IS NOT NULL AND folder IS NOT NULL AND uidvalidity IS NOT NULL AND uid IS NOT NULL;
CREATE INDEX idx_mail_deleted_at ON mail_messages (deleted_at);

-- 邮件脱敏 FTS5 全文索引：仅索引脱敏后的 subject / from_address / from_name / summary_text，
-- 严禁索引 verification_code_ref、原始 EML 或未清洗正文；同事务跟随 INSERT / UPDATE / 软删同步。
CREATE VIRTUAL TABLE mail_messages_fts USING fts5 (
    subject,
    from_address,
    from_name,
    summary_text,
    tokenize = 'unicode61'
);

CREATE TRIGGER mail_messages_fts_ai AFTER INSERT ON mail_messages
WHEN new.deleted_at IS NULL
BEGIN
    INSERT INTO mail_messages_fts (rowid, subject, from_address, from_name, summary_text)
    VALUES (
        new.rowid,
        new.subject,
        COALESCE(new.from_address, ''),
        COALESCE(new.from_name, ''),
        COALESCE(
            CASE
                WHEN json_valid(new.extracted_summary_json)
                    THEN json_extract(new.extracted_summary_json, '$.summary_text')
                ELSE NULL
            END,
            ''
        )
    );
END;

CREATE TRIGGER mail_messages_fts_ad AFTER DELETE ON mail_messages BEGIN
    DELETE FROM mail_messages_fts WHERE rowid = old.rowid;
END;

CREATE TRIGGER mail_messages_fts_au AFTER UPDATE ON mail_messages BEGIN
    DELETE FROM mail_messages_fts WHERE rowid = old.rowid;
    INSERT INTO mail_messages_fts (rowid, subject, from_address, from_name, summary_text)
    SELECT
        new.rowid,
        new.subject,
        COALESCE(new.from_address, ''),
        COALESCE(new.from_name, ''),
        COALESCE(
            CASE
                WHEN json_valid(new.extracted_summary_json)
                    THEN json_extract(new.extracted_summary_json, '$.summary_text')
                ELSE NULL
            END,
            ''
        )
    WHERE new.deleted_at IS NULL;
END;

INSERT INTO mail_messages_fts (rowid, subject, from_address, from_name, summary_text)
SELECT
    rowid,
    subject,
    COALESCE(from_address, ''),
    COALESCE(from_name, ''),
    COALESCE(
        CASE
            WHEN json_valid(extracted_summary_json)
                THEN json_extract(extracted_summary_json, '$.summary_text')
            ELSE NULL
        END,
        ''
    )
FROM mail_messages
WHERE deleted_at IS NULL;

-- 习惯公式（加密模板引用）与历史密码 keyed HMAC 防撞库指纹表（零明文密码）。
CREATE TABLE password_patterns (
    id                  TEXT PRIMARY KEY NOT NULL,
    name                TEXT NOT NULL CHECK (length(trim(name)) > 0),
    template_ref_json   TEXT NOT NULL CHECK (
                            length(trim(template_ref_json)) > 0
                            AND json_valid(template_ref_json)
                            AND json_type(template_ref_json) = 'object'
                        ),
    is_default          INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    min_length          INTEGER NOT NULL DEFAULT 12 CHECK (min_length >= 12 AND min_length <= 128),
    min_char_classes    INTEGER NOT NULL DEFAULT 3 CHECK (min_char_classes BETWEEN 3 AND 4),
    hmac_version        TEXT NOT NULL DEFAULT 'password-hmac/v1' CHECK (hmac_version = 'password-hmac/v1'),
    backfill_completed  INTEGER NOT NULL DEFAULT 0 CHECK (backfill_completed IN (0, 1)),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE TABLE password_fingerprints (
    id                  TEXT PRIMARY KEY NOT NULL,
    entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    source_kind         TEXT NOT NULL CHECK (source_kind IN ('entity_current', 'field_history', 'registration_draft')),
    cold_blob_id        TEXT NOT NULL CHECK (length(cold_blob_id) = 64),
    hmac_hex            TEXT NOT NULL CHECK (length(hmac_hex) = 64),
    hmac_version        TEXT NOT NULL DEFAULT 'password-hmac/v1' CHECK (hmac_version = 'password-hmac/v1'),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    UNIQUE (entity_id, source_kind, cold_blob_id, hmac_version)
) STRICT;

CREATE INDEX idx_pwd_fp_hmac ON password_fingerprints (hmac_version, hmac_hex);
CREATE INDEX idx_pwd_fp_entity ON password_fingerprints (entity_id);
