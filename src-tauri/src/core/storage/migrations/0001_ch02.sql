-- CH-02 v1 初始迁移：七张本地真相表 + 用户分组 + 非敏感 FTS5 索引。
-- 由 SqlCipherDb 以单事务执行；schema_version 由 migrations.rs 写入 _meta。

CREATE TABLE groups (
    id                      TEXT PRIMARY KEY NOT NULL,
    name                    TEXT NOT NULL,
    cross_group_isolation   INTEGER NOT NULL DEFAULT 0 CHECK (cross_group_isolation IN (0, 1)),
    sort_order              INTEGER NOT NULL DEFAULT 0,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER
) STRICT;

CREATE TABLE entities (
    id                      TEXT PRIMARY KEY NOT NULL,
    entity_type             TEXT NOT NULL CHECK (entity_type IN (
                                'identity', 'address', 'card', 'phone', 'email',
                                'proxy_node', 'browser_container', 'platform_account',
                                'cloud_account', 'ssh_key')),
    display_name            TEXT NOT NULL,
    region_code             TEXT,
    status                  TEXT NOT NULL CHECK (status IN (
                                'normal', 'expiring', 'appealing', 'banned', 'risk_hold', 'archived')),
    attributes_json         TEXT NOT NULL,
    risk_json               TEXT NOT NULL DEFAULT '[]',
    tags_json               TEXT NOT NULL DEFAULT '[]',
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    archived_at             INTEGER
) STRICT;

CREATE INDEX idx_entities_type      ON entities (entity_type);
CREATE INDEX idx_entities_status    ON entities (status);
CREATE INDEX idx_entities_display   ON entities (display_name);
CREATE INDEX idx_entities_region    ON entities (region_code);

CREATE TABLE entity_groups (
    entity_id               TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    group_id                TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (entity_id, group_id)
) STRICT;

CREATE INDEX idx_entity_groups_group ON entity_groups (group_id);

CREATE TABLE edges (
    id                      TEXT PRIMARY KEY NOT NULL,
    from_entity_id          TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    to_entity_id            TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation                TEXT NOT NULL CHECK (relation IN (
                                'owns', 'uses', 'registered_with', 'billed_to', 'recovery_of',
                                'bound_to', 'same_address', 'same_ip_cidr', 'same_container',
                                'ssh_fingerprint_match', 'member_of_group', 'subscription_of',
                                'appeal_of', 'derived_from', 'custom')),
    group_id                TEXT REFERENCES groups(id) ON DELETE SET NULL,
    first_seen_at           INTEGER,
    last_seen_at            INTEGER,
    metadata_json           TEXT NOT NULL DEFAULT '{}',
    risk_json               TEXT NOT NULL DEFAULT '[]',
    created_at              INTEGER NOT NULL,
    CHECK (from_entity_id <> to_entity_id)
) STRICT;

CREATE INDEX idx_edges_from     ON edges (from_entity_id);
CREATE INDEX idx_edges_to       ON edges (to_entity_id);
CREATE INDEX idx_edges_relation ON edges (relation);

-- 仅非高敏结构性元数据进入 FTS5；attributes / 密码 / 卡号 / 邮件正文永不入索引。
CREATE VIRTUAL TABLE entities_fts USING fts5 (
    display_name,
    entity_type,
    region_code,
    content = 'entities',
    content_rowid = 'rowid',
    tokenize = 'unicode61'
);

CREATE TRIGGER entities_fts_ai AFTER INSERT ON entities BEGIN
    INSERT INTO entities_fts (rowid, display_name, entity_type, region_code)
    VALUES (new.rowid, new.display_name, new.entity_type, new.region_code);
END;

CREATE TRIGGER entities_fts_ad AFTER DELETE ON entities BEGIN
    INSERT INTO entities_fts (entities_fts, rowid, display_name, entity_type, region_code)
    VALUES ('delete', old.rowid, old.display_name, old.entity_type, old.region_code);
END;

CREATE TRIGGER entities_fts_au AFTER UPDATE ON entities BEGIN
    INSERT INTO entities_fts (entities_fts, rowid, display_name, entity_type, region_code)
    VALUES ('delete', old.rowid, old.display_name, old.entity_type, old.region_code);
    INSERT INTO entities_fts (rowid, display_name, entity_type, region_code)
    VALUES (new.rowid, new.display_name, new.entity_type, new.region_code);
END;

CREATE TABLE mail_messages (
    id                          TEXT PRIMARY KEY NOT NULL,
    mailbox_entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    remote_uid                  TEXT NOT NULL,
    folder                      TEXT,
    from_address                TEXT,
    from_name                   TEXT,
    to_addresses_json           TEXT NOT NULL DEFAULT '[]',
    subject                     TEXT NOT NULL,
    received_at                 INTEGER NOT NULL,
    event_class                 TEXT NOT NULL CHECK (event_class IN (
                                    'verification_code', 'security_alert', 'billing_receipt',
                                    'appeal_update', 'account_notice', 'marketing', 'other')),
    extracted_summary_json      TEXT,
    verification_code_ref_json  TEXT,
    verification_expires_at     INTEGER,
    raw_eml_ref_json            TEXT,
    body_text_ref_json          TEXT,
    attachments_json            TEXT NOT NULL DEFAULT '[]',
    linked_platform_ids_json    TEXT NOT NULL DEFAULT '[]',
    link_status                 TEXT NOT NULL CHECK (link_status IN (
                                    'linked', 'pending', 'ignored', 'unmatched')),
    risk_flags_json             TEXT NOT NULL DEFAULT '[]',
    is_read                     INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
    labels_json                 TEXT NOT NULL DEFAULT '[]',
    created_at                  INTEGER NOT NULL,
    UNIQUE (mailbox_entity_id, remote_uid)
) STRICT;

CREATE INDEX idx_mail_mailbox_time ON mail_messages (mailbox_entity_id, received_at DESC);
CREATE INDEX idx_mail_link_status  ON mail_messages (link_status);
CREATE INDEX idx_mail_event_class  ON mail_messages (event_class);

CREATE TABLE ip_snapshots (
    id                                  TEXT PRIMARY KEY NOT NULL,
    exact_ip                            TEXT NOT NULL,
    cidr                                TEXT NOT NULL,
    asn                                 INTEGER,
    asn_org                             TEXT,
    network_type                        TEXT NOT NULL CHECK (network_type IN (
                                            'residential_isp', 'business_isp', 'datacenter',
                                            'proxy', 'mobile', 'unknown')),
    risk_score                          INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    country_code                        TEXT NOT NULL,
    region_code                         TEXT,
    city                                TEXT,
    postal_code                         TEXT,
    captured_at                         INTEGER NOT NULL,
    source                              TEXT NOT NULL CHECK (source IN (
                                            'registration', 'appeal', 'login',
                                            'health_check', 'manual', 'import')),
    proxy_node_id                       TEXT REFERENCES entities(id) ON DELETE SET NULL,
    bound_platform_ids_json             TEXT NOT NULL DEFAULT '[]',
    bound_registration_draft_ids_json   TEXT NOT NULL DEFAULT '[]',
    created_at                          INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_ip_cidr        ON ip_snapshots (cidr);
CREATE INDEX idx_ip_captured    ON ip_snapshots (captured_at DESC);
CREATE INDEX idx_ip_proxy_node  ON ip_snapshots (proxy_node_id);

CREATE TABLE usage_events (
    id                  TEXT PRIMARY KEY NOT NULL,
    action              TEXT NOT NULL CHECK (action IN (
                            'private_copy', 'reveal', 'ssh_sign', 'totp_copy', 'password_copy',
                            'card_pan_copy', 'cvv_copy', 'address_copy', 'phone_copy',
                            'email_copy', 'field_restore', 'export')),
    target_entity_id    TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    target_field        TEXT,
    platform_id         TEXT REFERENCES entities(id) ON DELETE SET NULL,
    group_id            TEXT REFERENCES groups(id) ON DELETE SET NULL,
    context             TEXT NOT NULL CHECK (context IN (
                            'overview', 'vault', 'registration', 'mail_hub', 'graph',
                            'console', 'system')),
    occurred_at         INTEGER NOT NULL,
    session_id          TEXT,
    detail              TEXT
) STRICT;

CREATE INDEX idx_usage_target_time ON usage_events (target_entity_id, occurred_at DESC);
CREATE INDEX idx_usage_action_time ON usage_events (action, occurred_at DESC);
CREATE INDEX idx_usage_time        ON usage_events (occurred_at DESC);

CREATE TABLE field_history (
    id                  TEXT PRIMARY KEY NOT NULL,
    entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    field_path          TEXT NOT NULL,
    old_value_masked    TEXT,
    new_value_masked    TEXT,
    old_value_ref_json  TEXT,
    new_value_ref_json  TEXT,
    change_source       TEXT NOT NULL CHECK (change_source IN (
                            'manual_edit', 'bulk_import', 'graph_rebind',
                            'migration', 'ai_proposal', 'field_restore')),
    actor               TEXT NOT NULL CHECK (actor IN (
                            'human', 'agent', 'import', 'migration', 'system')),
    changed_at          INTEGER NOT NULL,
    batch_id            TEXT,
    restored_from_id    TEXT REFERENCES field_history(id) ON DELETE SET NULL,
    note                TEXT
) STRICT;

CREATE INDEX idx_history_entity_time ON field_history (entity_id, changed_at DESC);
CREATE INDEX idx_history_batch       ON field_history (batch_id);

CREATE TABLE appeal_logs (
    id                          TEXT PRIMARY KEY NOT NULL,
    log_type                    TEXT NOT NULL CHECK (log_type IN ('appeal', 'local_audit')),
    platform_entity_id          TEXT REFERENCES entities(id) ON DELETE CASCADE,
    error_code                  TEXT,
    ticket_no                   TEXT,
    status                      TEXT NOT NULL CHECK (status IN (
                                    'open', 'awaiting_reply', 'resolved', 'rejected', 'closed')),
    opened_at                   INTEGER NOT NULL,
    closed_at                   INTEGER,
    timeline_json               TEXT NOT NULL DEFAULT '[]',
    template_json               TEXT,
    sensitive_audit             INTEGER NOT NULL DEFAULT 0 CHECK (sensitive_audit IN (0, 1)),
    related_usage_event_ids_json TEXT NOT NULL DEFAULT '[]',
    summary                     TEXT,
    notes                       TEXT,
    created_at                  INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_appeal_platform ON appeal_logs (platform_entity_id, opened_at DESC);
CREATE INDEX idx_appeal_status   ON appeal_logs (status);

CREATE TABLE registration_drafts (
    id                      TEXT PRIMARY KEY NOT NULL,
    title                   TEXT NOT NULL,
    target_platform_name    TEXT NOT NULL,
    platform_entity_id      TEXT REFERENCES entities(id) ON DELETE SET NULL,
    status                  TEXT NOT NULL CHECK (status IN (
                                'draft', 'ready', 'submitted', 'promoted', 'discarded')),
    checklist_json          TEXT NOT NULL,
    form_mode               TEXT NOT NULL CHECK (form_mode IN ('basic', 'full')),
    fields_json             TEXT NOT NULL DEFAULT '[]',
    password_policy_json    TEXT,
    temp_assets_json        TEXT NOT NULL DEFAULT '[]',
    receipt_json            TEXT,
    risk_tier               TEXT CHECK (risk_tier IN ('low', 'medium', 'high')),
    promoted_entity_id      TEXT REFERENCES entities(id) ON DELETE SET NULL,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_drafts_status ON registration_drafts (status, updated_at DESC);

INSERT INTO _meta (key, value) VALUES ('contract_version', 'ch02.1')
ON CONFLICT(key) DO UPDATE SET value = excluded.value;
