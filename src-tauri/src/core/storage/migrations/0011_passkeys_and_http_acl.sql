-- Wave R6-2A 迁移（schema_version 10 -> 11）：纯加性、单事务执行。
-- 1. passkeys：原生 FIDO2/WebAuthn Passkey 非敏元数据表（私钥严格落 .avcb blob_kind = 6，零入 FTS5）。
-- 2. http_acl_rules：每客户端/每凭据 HTTP 方法与路径前缀白名单预留底座（WO-R6-02B 消费）。
-- 3. 不可变性保护：backup_eligible / credential_id_b64u / rp_id / cose_alg 写入后不可更改。

CREATE TABLE IF NOT EXISTS passkeys (
    id                  TEXT    PRIMARY KEY NOT NULL,
    entity_id           TEXT    REFERENCES entities(id) ON DELETE CASCADE,
    credential_id_b64u  TEXT    NOT NULL UNIQUE CHECK (length(trim(credential_id_b64u)) > 0),
    rp_id               TEXT    NOT NULL CHECK (length(trim(rp_id)) > 0),
    rp_name             TEXT    NOT NULL DEFAULT '',
    user_handle_b64u    TEXT    NOT NULL,
    user_name           TEXT    NOT NULL DEFAULT '',
    cose_alg            INTEGER NOT NULL CHECK (cose_alg IN (-7, -8)), -- -7=ES256, -8=EdDSA
    sign_count          INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    backup_eligible     INTEGER NOT NULL DEFAULT 1 CHECK (backup_eligible IN (0, 1)),
    backup_state        INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
    aaguid              TEXT    NOT NULL DEFAULT '',
    private_key_blob_id TEXT    NOT NULL CHECK (length(trim(private_key_blob_id)) > 0),
    transports_json     TEXT    NOT NULL DEFAULT '[]'
                        CHECK (json_valid(transports_json) AND json_type(transports_json) = 'array'),
    last_used_at        INTEGER,
    created_at          INTEGER NOT NULL CHECK (created_at >= 0),
    updated_at          INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_passkeys_rp_id
    ON passkeys (rp_id, entity_id);

CREATE TRIGGER IF NOT EXISTS trg_passkeys_immutable_fields
BEFORE UPDATE OF backup_eligible, credential_id_b64u, rp_id, cose_alg ON passkeys
FOR EACH ROW
WHEN OLD.backup_eligible IS NOT NEW.backup_eligible
  OR OLD.credential_id_b64u IS NOT NEW.credential_id_b64u
  OR OLD.rp_id IS NOT NEW.rp_id
  OR OLD.cose_alg IS NOT NEW.cose_alg
BEGIN
    SELECT RAISE(ABORT, 'PASSKEY_IMMUTABLE_FIELD');
END;

CREATE TABLE IF NOT EXISTS http_acl_rules (
    id                           TEXT    PRIMARY KEY NOT NULL,
    client_id                    TEXT    NOT NULL CHECK (length(trim(client_id)) > 0),
    entity_id                    TEXT    REFERENCES entities(id) ON DELETE CASCADE,
    allowed_methods_json         TEXT    NOT NULL DEFAULT '[]'
                                 CHECK (json_valid(allowed_methods_json) AND json_type(allowed_methods_json) = 'array'),
    allowed_path_prefixes_json   TEXT    NOT NULL DEFAULT '[]'
                                 CHECK (json_valid(allowed_path_prefixes_json) AND json_type(allowed_path_prefixes_json) = 'array'),
    approval_mode                TEXT    NOT NULL DEFAULT 'each'
                                 CHECK (approval_mode IN ('each', 'session', 'auto_readonly')),
    updated_at                   INTEGER NOT NULL CHECK (updated_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_http_acl_rules_client
    ON http_acl_rules (client_id, entity_id);
