-- CH-02 v5 迁移（Phase 2B）：重建 mail_channels（扩展 OAuth2/Cloudflare 协议与凭据版本槽）+ 白名单目录与防 TOCTOU 粉碎回执表。
-- 警告：禁止在开启 PRAGMA foreign_keys = ON 时直接执行本文件！
-- 0004 中 mail_messages.channel_id 外键带 ON DELETE SET NULL；必须由 migrations.rs 专用函数在事务外执行
-- `PRAGMA foreign_keys = OFF;` 后进入 `BEGIN IMMEDIATE` 执行本脚本，并核对 mail_messages 完整度与
-- `PRAGMA foreign_key_check` 返回 0 行后再提交并恢复 `PRAGMA foreign_keys = ON;`。

CREATE TABLE mail_channels_new (
    id                  TEXT PRIMARY KEY NOT NULL,
    mailbox_entity_id   TEXT NOT NULL UNIQUE REFERENCES entities(id) ON DELETE CASCADE,
    protocol            TEXT NOT NULL CHECK (protocol IN (
                            'imap_readonly',
                            'proton_bridge',
                            'eml_import',
                            'gmail_oauth2',
                            'outlook_oauth2',
                            'cloudflare_worker'
                        )),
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
    cred_format_version INTEGER NOT NULL DEFAULT 0 CHECK (cred_format_version >= 0),
    cred_version        INTEGER NOT NULL DEFAULT 1 CHECK (cred_version >= 1),
    reauth_required     INTEGER NOT NULL DEFAULT 0 CHECK (reauth_required IN (0, 1)),
    oauth_client_id     TEXT CHECK (oauth_client_id IS NULL OR length(trim(oauth_client_id)) > 0),
    oauth_redirect_uri  TEXT CHECK (oauth_redirect_uri IS NULL OR length(trim(oauth_redirect_uri)) > 0),
    worker_endpoint_url TEXT CHECK (worker_endpoint_url IS NULL OR length(trim(worker_endpoint_url)) > 0),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

INSERT INTO mail_channels_new (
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
    cred_format_version,
    cred_version,
    reauth_required,
    oauth_client_id,
    oauth_redirect_uri,
    worker_endpoint_url,
    created_at,
    updated_at
)
SELECT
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
    0,
    1,
    0,
    NULL,
    NULL,
    NULL,
    created_at,
    updated_at
FROM mail_channels;

DROP TABLE mail_channels;
ALTER TABLE mail_channels_new RENAME TO mail_channels;

CREATE INDEX idx_mail_channels_proxy ON mail_channels (proxy_node_id);
CREATE INDEX idx_mail_channels_status ON mail_channels (sync_status);

CREATE TABLE scan_whitelist_roots (
    id                  TEXT PRIMARY KEY NOT NULL,
    canonical_path      TEXT NOT NULL UNIQUE CHECK (length(trim(canonical_path)) > 0),
    label               TEXT CHECK (label IS NULL OR length(trim(label)) > 0),
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    last_scanned_at     INTEGER CHECK (last_scanned_at IS NULL OR last_scanned_at >= 0),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE INDEX idx_scan_whitelist_enabled ON scan_whitelist_roots (enabled);

CREATE TABLE shred_receipts (
    id                  TEXT PRIMARY KEY NOT NULL,
    whitelist_root_id   TEXT NOT NULL REFERENCES scan_whitelist_roots(id) ON DELETE RESTRICT,
    canonical_path      TEXT NOT NULL CHECK (length(trim(canonical_path)) > 0),
    volume_serial       INTEGER NOT NULL CHECK (volume_serial >= 0),
    file_index_hi       INTEGER NOT NULL CHECK (file_index_hi >= 0),
    file_index_lo       INTEGER NOT NULL CHECK (file_index_lo >= 0),
    file_sha256         TEXT NOT NULL CHECK (length(file_sha256) = 64),
    entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    cold_blob_id        TEXT NOT NULL CHECK (length(cold_blob_id) = 64),
    status              TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('ready', 'shredding', 'shredded', 'shred_failed')),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0),
    shredded_at         INTEGER CHECK (shredded_at IS NULL OR shredded_at >= 0),
    error_message       TEXT
) STRICT;

CREATE INDEX idx_shred_receipts_status ON shred_receipts (status);
CREATE INDEX idx_shred_receipts_entity ON shred_receipts (entity_id);
CREATE INDEX idx_shred_receipts_root ON shred_receipts (whitelist_root_id);
