-- CH-02 v2 迁移：AI 零信任写入闸（staging_proposals）+ 取用事件语义分类。
-- 由 SqlCipherDb 以单事务执行；schema_version 由 migrations.rs 写入 _meta。
-- 0001_ch02.sql 保持冻结，本文件只做增量变更。

CREATE TABLE staging_proposals (
    id                       TEXT PRIMARY KEY NOT NULL,
    source                   TEXT NOT NULL CHECK (source IN ('parser', 'imap', 'mcp', 'ide', 'import')),
    actor                    TEXT NOT NULL CHECK (actor IN ('human', 'agent', 'import', 'migration', 'system')),
    target_entity_id         TEXT REFERENCES entities(id) ON DELETE SET NULL,
    expected_target_revision TEXT CHECK (expected_target_revision IS NULL OR length(trim(expected_target_revision)) > 0),
    action                   TEXT NOT NULL CHECK (action IN ('create', 'update', 'merge', 'archive')),
    payload_json             TEXT NOT NULL CHECK (length(trim(payload_json)) > 0 AND json_valid(payload_json) AND json_type(payload_json) = 'object'),
    diff_summary_json        TEXT NOT NULL DEFAULT '{}' CHECK (length(trim(diff_summary_json)) > 0 AND json_valid(diff_summary_json) AND json_type(diff_summary_json) = 'object'),
    status                   TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at               INTEGER NOT NULL CHECK (created_at >= 0),
    resolved_at              INTEGER CHECK (resolved_at IS NULL OR resolved_at >= 0),
    resolved_by              TEXT,
    CHECK (action = 'create' OR target_entity_id IS NULL OR expected_target_revision IS NOT NULL),
    CHECK (
        (status = 'pending' AND resolved_at IS NULL AND resolved_by IS NULL)
        OR
        (status IN ('approved', 'rejected') AND resolved_at IS NOT NULL AND resolved_by IS NOT NULL AND length(trim(resolved_by)) > 0)
    )
) STRICT;

CREATE INDEX idx_staging_status_time ON staging_proposals (status, created_at DESC);
CREATE INDEX idx_staging_source_status ON staging_proposals (source, status);
CREATE INDEX idx_staging_target_entity ON staging_proposals (target_entity_id);

ALTER TABLE usage_events ADD COLUMN kind TEXT NOT NULL DEFAULT 'usage'
    CHECK (kind IN (
        'usage', 'copy', 'private_copy', 'reveal', 'ssh_sign', 'totp_copy',
        'otp_copy', 'field_restore', 'export', 'audit', 'system'
    ));

CREATE TABLE usage_event_kinds (
    kind        TEXT PRIMARY KEY NOT NULL,
    category    TEXT NOT NULL CHECK (category IN ('clipboard', 'reveal', 'crypto', 'history', 'audit', 'system')),
    description TEXT NOT NULL
) STRICT;

INSERT INTO usage_event_kinds (kind, category, description) VALUES
    ('usage', 'system', '通用取用事件（未细分语义）'),
    ('copy', 'clipboard', '通用复制到剪贴板'),
    ('private_copy', 'clipboard', '私密字段复制（密码 / 卡号 / CVV）'),
    ('reveal', 'reveal', '明文显露（按住查看）'),
    ('ssh_sign', 'crypto', 'SSH 签名调用'),
    ('totp_copy', 'clipboard', 'TOTP 动态验证码复制'),
    ('otp_copy', 'clipboard', '邮件 OTP 验证码直拷'),
    ('field_restore', 'history', '字段历史一键恢复'),
    ('export', 'audit', '受控导出'),
    ('audit', 'audit', '本地敏感审计事件'),
    ('system', 'system', '系统维护事件');
