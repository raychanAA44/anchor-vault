-- CH-02 v6 迁移（Phase 3）：重建 staging_proposals（source CHECK 纳入 'sync_conflict'）
-- + 新建 import_batches / sync_peers / sync_pending_queue / snapshot_records。
-- 警告：禁止在开启 PRAGMA foreign_keys = ON 时直接执行本文件！
-- 0003 中 staging_resolution_logs.proposal_id 外键带 ON DELETE CASCADE；必须由 migrations.rs
-- `apply_migration_0006` 在事务外执行 `PRAGMA foreign_keys = OFF;` 后进入 `BEGIN IMMEDIATE`
-- 执行本脚本，核对 staging_proposals 与 staging_resolution_logs 行数及内容哈希 100% 一致、
-- 3 个既有索引完整重建且 `PRAGMA foreign_key_check` 返回 0 行后再提交并恢复 `PRAGMA foreign_keys = ON;`。

CREATE TABLE staging_proposals_new (
    id                       TEXT PRIMARY KEY NOT NULL,
    source                   TEXT NOT NULL CHECK (source IN ('parser', 'imap', 'mcp', 'ide', 'import', 'sync_conflict')),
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

INSERT INTO staging_proposals_new (
    id,
    source,
    actor,
    target_entity_id,
    expected_target_revision,
    action,
    payload_json,
    diff_summary_json,
    status,
    created_at,
    resolved_at,
    resolved_by
)
SELECT
    id,
    source,
    actor,
    target_entity_id,
    expected_target_revision,
    action,
    payload_json,
    diff_summary_json,
    status,
    created_at,
    resolved_at,
    resolved_by
FROM staging_proposals;

DROP TABLE staging_proposals;
ALTER TABLE staging_proposals_new RENAME TO staging_proposals;

CREATE INDEX idx_staging_status_time ON staging_proposals (status, created_at DESC);
CREATE INDEX idx_staging_source_status ON staging_proposals (source, status);
CREATE INDEX idx_staging_target_entity ON staging_proposals (target_entity_id);

CREATE TABLE import_batches (
    id                 TEXT PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    source_format      TEXT NOT NULL CHECK (length(trim(source_format)) > 0),
    created_at         INTEGER NOT NULL CHECK (created_at >= 0),
    status             TEXT NOT NULL CHECK (status IN ('committed', 'rolled_back', 'partial_rollback')),
    summary_json       TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(summary_json) AND json_type(summary_json) = 'object'),
    pre_images_json    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(pre_images_json) AND json_type(pre_images_json) IN ('array', 'object')),
    post_versions_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(post_versions_json) AND json_type(post_versions_json) IN ('array', 'object')),
    rolled_back_at     INTEGER CHECK (rolled_back_at IS NULL OR rolled_back_at >= 0)
) STRICT;

CREATE INDEX idx_import_batches_created ON import_batches (created_at DESC);

CREATE TABLE sync_peers (
    device_id          TEXT PRIMARY KEY NOT NULL CHECK (length(trim(device_id)) > 0),
    device_name        TEXT NOT NULL CHECK (length(trim(device_name)) > 0),
    public_key_b64     TEXT NOT NULL CHECK (length(trim(public_key_b64)) > 0),
    trusted            INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1)),
    last_verified_seq  INTEGER NOT NULL DEFAULT 0 CHECK (last_verified_seq >= 0),
    last_verified_hash TEXT,
    fork_quarantined   INTEGER NOT NULL DEFAULT 0 CHECK (fork_quarantined IN (0, 1)),
    updated_at         INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE TABLE sync_pending_queue (
    id                          TEXT PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    device_id                   TEXT NOT NULL REFERENCES sync_peers(device_id) ON DELETE CASCADE,
    seq_no                      INTEGER NOT NULL CHECK (seq_no >= 1),
    delta_hash                  TEXT NOT NULL CHECK (length(trim(delta_hash)) > 0),
    prev_hash                   TEXT,
    missing_reason              TEXT NOT NULL CHECK (length(trim(missing_reason)) > 0),
    referenced_blob_hashes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(referenced_blob_hashes_json) AND json_type(referenced_blob_hashes_json) = 'array'),
    received_at                 INTEGER NOT NULL CHECK (received_at >= 0),
    UNIQUE (device_id, seq_no, delta_hash)
) STRICT;

CREATE INDEX idx_sync_pending_device_seq ON sync_pending_queue (device_id, seq_no);

CREATE TABLE snapshot_records (
    id                    TEXT PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    generation            INTEGER NOT NULL CHECK (generation >= 0),
    kind                  TEXT NOT NULL CHECK (kind IN ('manual', 'auto', 'pre_migration', 'pre_rekey')),
    schema_version        INTEGER NOT NULL CHECK (schema_version >= 1),
    file_name             TEXT NOT NULL CHECK (length(trim(file_name)) > 0),
    db_sha256             TEXT NOT NULL CHECK (length(db_sha256) = 64),
    referenced_blobs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(referenced_blobs_json) AND json_type(referenced_blobs_json) = 'array'),
    envelope_path         TEXT NOT NULL CHECK (length(trim(envelope_path)) > 0),
    size_bytes            INTEGER NOT NULL CHECK (size_bytes >= 0),
    created_at            INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;

CREATE INDEX idx_snapshot_records_created ON snapshot_records (created_at DESC, generation DESC);
