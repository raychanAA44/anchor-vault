-- Wave R4-11 · 平台政策动态更新引擎（Platform Policy Engine）
--
-- 严格物理分层：
-- * `official_fact_json`：官方政策事实层（仅经防幻觉硬校验 + Diff 确认后合并更新）；
-- * `user_override_json`：用户实测覆写层（官方刷新与 Diff 合并永不覆盖）；
-- * 零明文凭据存储，全部置于 SQLCipher 加密库内。

CREATE TABLE IF NOT EXISTS platform_policies (
    platform_id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    official_fact_json TEXT NOT NULL,
    user_override_json TEXT NOT NULL DEFAULT '{}',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    published_date TEXT NOT NULL,
    last_verified_at INTEGER NOT NULL,
    ttl_days INTEGER NOT NULL DEFAULT 30,
    schema_version INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_platform_policies_updated
    ON platform_policies(updated_at DESC, platform_id ASC);
