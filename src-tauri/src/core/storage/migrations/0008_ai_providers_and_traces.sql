-- Anchor Vault Schema v8 · 统一 AI Provider 引擎、脱敏会话与 Trace 审计表（纯加性迁移）
-- 铁律：ai_providers 严禁存储任何明文 API Key，仅允许保存 credential_entity_id 指针。

CREATE TABLE IF NOT EXISTS ai_providers (
    id                    TEXT PRIMARY KEY,
    name                  TEXT NOT NULL,
    protocol              TEXT NOT NULL CHECK (protocol IN ('ollama_native', 'openai_compat', 'anthropic', 'gemini')),
    base_url              TEXT NOT NULL,
    model_id              TEXT NOT NULL,
    fast_model_id         TEXT,
    credential_entity_id  TEXT,
    proxy_mode            TEXT NOT NULL DEFAULT 'direct' CHECK (proxy_mode IN ('direct', 'http_connect')),
    proxy_url             TEXT,
    timeout_ms            INTEGER NOT NULL DEFAULT 15000 CHECK (timeout_ms >= 1000 AND timeout_ms <= 120000),
    max_tokens            INTEGER NOT NULL DEFAULT 2048 CHECK (max_tokens >= 64 AND max_tokens <= 32768),
    daily_token_limit     INTEGER NOT NULL DEFAULT 0 CHECK (daily_token_limit >= 0),
    is_default            INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    sync_scope            TEXT NOT NULL DEFAULT 'local_only' CHECK (sync_scope IN ('local_only', 'vault_synced')),
    updated_at            INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_providers_default_enabled
    ON ai_providers (is_default DESC, enabled DESC, updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_sessions (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    provider_id TEXT,
    model_id    TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_sessions_updated
    ON ai_sessions (updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_messages (
    id                     TEXT PRIMARY KEY,
    session_id             TEXT NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    role                   TEXT NOT NULL CHECK (role IN ('system', 'user', 'assistant')),
    sanitized_body         TEXT NOT NULL,
    airlock_redacted_count INTEGER NOT NULL DEFAULT 0,
    created_at             INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_session_created
    ON ai_messages (session_id, created_at ASC);

CREATE TABLE IF NOT EXISTS ai_traces (
    id                     TEXT PRIMARY KEY,
    session_id             TEXT,
    provider_id            TEXT,
    protocol               TEXT NOT NULL,
    model_id               TEXT NOT NULL,
    route_tier             TEXT NOT NULL,
    outcome                TEXT NOT NULL,
    prompt_tokens          INTEGER NOT NULL DEFAULT 0,
    completion_tokens      INTEGER NOT NULL DEFAULT 0,
    total_tokens           INTEGER NOT NULL DEFAULT 0,
    latency_ms             INTEGER NOT NULL DEFAULT 0,
    cred_sha256_prefix     TEXT,
    airlock_redacted_count INTEGER NOT NULL DEFAULT 0,
    detail                 TEXT NOT NULL DEFAULT '',
    created_at             INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_traces_provider_created
    ON ai_traces (provider_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_traces_created
    ON ai_traces (created_at DESC);
