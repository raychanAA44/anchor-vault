-- CH-02 v3 增量迁移：实体/边严格单调版本列 + 审批解析审计表。
-- 0001_ch02.sql / 0002_staging.sql 已冻结只读；本迁移仅追加列与审计表。
-- 版本号由 SQL 原子递增（version = version + 1），禁止应用层按时间戳推导。

ALTER TABLE entities ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1);
ALTER TABLE edges ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1);

CREATE TABLE staging_resolution_logs (
    id                       TEXT PRIMARY KEY NOT NULL,
    proposal_id              TEXT NOT NULL REFERENCES staging_proposals(id) ON DELETE CASCADE,
    action                   TEXT NOT NULL CHECK (action IN ('approve', 'reject')),
    applied_entity_ids_json  TEXT NOT NULL DEFAULT '[]'
                                 CHECK (json_valid(applied_entity_ids_json)
                                        AND json_type(applied_entity_ids_json) = 'array'),
    applied_edge_ids_json    TEXT NOT NULL DEFAULT '[]'
                                 CHECK (json_valid(applied_edge_ids_json)
                                        AND json_type(applied_edge_ids_json) = 'array'),
    resolved_by              TEXT NOT NULL CHECK (length(trim(resolved_by)) > 0),
    resolved_at              INTEGER NOT NULL CHECK (resolved_at >= 0),
    note                     TEXT CHECK (note IS NULL OR length(note) <= 512)
) STRICT;

CREATE INDEX idx_resolution_logs_proposal ON staging_resolution_logs (proposal_id, resolved_at DESC);
