-- Wave R6-2C 迁移（schema_version 11 -> 12）：纯加性、单事务执行。
-- 1. groups 扩展：travel_safe 行程模式分组白名单标记 + share_group_id 家庭共享组关联。
-- 2. emergency_policies：Shamir M-of-N / 延时应急访问元数据（绝不存分片明文）。
-- 3. spend_requests / spend_guard_limits：Agentic Spend Guard 轨 B 事前护栏与幂等防重放台账。
-- 4. spend_reconciliation_bills：轨 B 审批放行后可选生成的待核销账单草稿（零 PAN/CVV 字段）。

ALTER TABLE groups ADD COLUMN travel_safe INTEGER NOT NULL DEFAULT 0 CHECK (travel_safe IN (0, 1));
ALTER TABLE groups ADD COLUMN share_group_id TEXT;

CREATE TABLE IF NOT EXISTS emergency_policies (
    id                    TEXT    PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    policy_kind           TEXT    NOT NULL CHECK (policy_kind IN ('shamir_m_of_n', 'dead_mans_switch')),
    threshold_m           INTEGER CHECK (threshold_m IS NULL OR threshold_m BETWEEN 2 AND 16),
    total_shares_n        INTEGER CHECK (total_shares_n IS NULL OR total_shares_n BETWEEN 2 AND 16),
    waiting_days          INTEGER CHECK (waiting_days IS NULL OR waiting_days >= 0),
    target_scope_json     TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(target_scope_json)),
    contact_pubkey_b64    TEXT,
    status                TEXT    NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'pending_release', 'revoked')),
    updated_at            INTEGER NOT NULL CHECK (updated_at >= 0),
    CHECK (threshold_m IS NULL OR total_shares_n IS NULL OR threshold_m <= total_shares_n)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_emergency_policies_status
    ON emergency_policies (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS spend_requests (
    id                  TEXT    PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    idempotency_key     TEXT    NOT NULL UNIQUE CHECK (length(trim(idempotency_key)) > 0),
    actor_id            TEXT    NOT NULL CHECK (length(trim(actor_id)) > 0),
    payment_entity_id   TEXT    REFERENCES entities(id) ON DELETE SET NULL,
    merchant_name       TEXT    NOT NULL CHECK (length(trim(merchant_name)) > 0),
    merchant_origin     TEXT    NOT NULL CHECK (length(trim(merchant_origin)) > 0),
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT    NOT NULL CHECK (length(trim(currency)) > 0),
    recurring_interval  TEXT,
    execution_mode      TEXT    NOT NULL
                        CHECK (execution_mode IN ('browser_autofill', 'virtual_card')),
    status              TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'consumed')),
    expires_at          INTEGER CHECK (expires_at IS NULL OR expires_at >= 0),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    resolved_at         INTEGER CHECK (resolved_at IS NULL OR resolved_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_spend_requests_status_created
    ON spend_requests (status, created_at);
CREATE INDEX IF NOT EXISTS idx_spend_requests_merchant
    ON spend_requests (merchant_origin);

CREATE TABLE IF NOT EXISTS spend_guard_limits (
    id                              TEXT    PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    single_tx_limit_minor           INTEGER NOT NULL CHECK (single_tx_limit_minor >= 0),
    daily_limit_minor               INTEGER NOT NULL CHECK (daily_limit_minor >= 0),
    currency                        TEXT    NOT NULL CHECK (length(trim(currency)) > 0),
    allowed_merchant_origins_json   TEXT    NOT NULL DEFAULT '[]'
                                    CHECK (json_valid(allowed_merchant_origins_json)
                                           AND json_type(allowed_merchant_origins_json) = 'array'),
    blocked_merchant_origins_json   TEXT    NOT NULL DEFAULT '[]'
                                    CHECK (json_valid(blocked_merchant_origins_json)
                                           AND json_type(blocked_merchant_origins_json) = 'array'),
    updated_at                      INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS spend_reconciliation_bills (
    id                  TEXT    PRIMARY KEY NOT NULL CHECK (length(trim(id)) > 0),
    spend_request_id    TEXT    NOT NULL UNIQUE REFERENCES spend_requests(id) ON DELETE CASCADE,
    merchant_name       TEXT    NOT NULL CHECK (length(trim(merchant_name)) > 0),
    merchant_origin     TEXT    NOT NULL CHECK (length(trim(merchant_origin)) > 0),
    amount_minor        INTEGER NOT NULL CHECK (amount_minor > 0),
    currency            TEXT    NOT NULL CHECK (length(trim(currency)) > 0),
    status              TEXT    NOT NULL DEFAULT 'pending_reconciliation'
                        CHECK (status IN ('pending_reconciliation', 'reconciled', 'void')),
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    reconciled_at       INTEGER CHECK (reconciled_at IS NULL OR reconciled_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_spend_bills_status_created
    ON spend_reconciliation_bills (status, created_at);
