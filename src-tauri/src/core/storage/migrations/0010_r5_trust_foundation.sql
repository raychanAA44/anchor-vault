-- Wave R5-1 信任底座迁移（schema_version 9 -> 10）：纯加性、单事务执行。
-- 1. audit_chain_events：前后咬合的防篡改哈希链审计表（绝不存明文密料）。
-- 2. rejected_proposal_tombstones：被拒提案不可逆 HMAC 指纹墓碑（零明文、跨同步与主口令轮换防回流）。
-- 3. machine_identities：R5-4 非人类/机器身份治理底座台账。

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

CREATE TABLE IF NOT EXISTS rejected_proposal_tombstones (
    fingerprint_hmac TEXT PRIMARY KEY NOT NULL CHECK (length(fingerprint_hmac) = 64),
    source           TEXT NOT NULL CHECK (length(trim(source)) > 0),
    action           TEXT NOT NULL CHECK (length(trim(action)) > 0),
    rejected_by      TEXT NOT NULL CHECK (length(trim(rejected_by)) > 0),
    rejected_at      INTEGER NOT NULL CHECK (rejected_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_rejected_tombstones_time
    ON rejected_proposal_tombstones (rejected_at DESC);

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