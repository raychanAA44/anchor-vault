//! WO-R6-02A · 独立集成黑盒验收：`DB-22`（FIDO CXF v1.0 无损往返 + 原子回滚）与
//! `ADV-13`（Passkey 原点锁 / 公共后缀拒止 / 真验签 / sign_count 单调 / 不可变锁 / FTS5 零泄漏）。

use std::fs;
use std::path::PathBuf;

use anchor_vault_lib::passkey::crypto::{
    assertion_signature_input, b64u_decode, b64u_encode, generate_key, pkcs8_b64u_from_der,
    verify_signature, PasskeyAlgorithm, COSE_ALG_EDDSA, COSE_ALG_ES256, PASSKEY_BLOB_KIND,
};
use anchor_vault_lib::passkey::cxf::{
    decrypt_cxf_envelope, encrypt_cxf_json, export_cxf, import_cxf, is_encrypted_cxf_envelope,
};
use anchor_vault_lib::passkey::{
    create_passkey, delete_passkey, list_passkeys, passkey_blob_kind, sign_assertion_for_passkey,
    CreatePasskeyInput, SignAssertionInput,
};
use anchor_vault_lib::{ColdStore, IpcErrorCode, SqlCipherDb};
use serde_json::{json, Value};

const PASSWORD: &str = "CorrectHorseBatteryStaple!2026";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const NOTE_SECRET: &str = "Safe note: recovery codes in drawer 21";
const CUSTOM_SECRET: &str = "cf-secret-token-998877";
const SECOND_NOTE_SECRET: &str = "Bob's second account note";

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-r602a-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TestVault {
    dir: PathBuf,
    db: SqlCipherDb,
    cold: ColdStore,
}

impl TestVault {
    fn new(tag: &str) -> Self {
        let dir = unique_dir(tag);
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x31u8; 32]).unwrap();
        assert_eq!(db.initialize().unwrap(), 11, "Schema v11 必须完成迁移");
        let cold = ColdStore::new(&dir, [0x5au8; 32]).unwrap();
        Self { dir, db, cold }
    }

    fn count(&self, sql: &str) -> i64 {
        self.db.query_i64(sql).unwrap_or_else(|err| panic!("{sql}: {err}"))
    }

    fn cold_files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.join("cold"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn snapshot(&self) -> (i64, i64, i64, Vec<String>) {
        (
            self.count("SELECT COUNT(*) FROM entities;"),
            self.count("SELECT COUNT(*) FROM passkeys;"),
            self.count("SELECT COUNT(*) FROM audit_chain_events;"),
            self.cold_files(),
        )
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn audit_count(db: &SqlCipherDb, action_kind: &str) -> i64 {
    db.query_i64(&format!(
        "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = '{action_kind}';"
    ))
    .unwrap()
}

fn find_item<'a>(doc: &'a Value, item_id: &str) -> &'a Value {
    doc["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|account| account["items"].as_array().unwrap().iter())
        .find(|item| item["id"].as_str() == Some(item_id))
        .unwrap_or_else(|| panic!("item {item_id} missing in exported CXF"))
}

fn find_credential<'a>(item: &'a Value, cred_type: &str) -> &'a Value {
    item["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cred| cred["type"].as_str() == Some(cred_type))
        .unwrap_or_else(|| panic!("credential {cred_type} missing"))
}

fn fts_safe_token(b64u: &str) -> String {
    let alnum: String = b64u.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let start = alnum.len() / 3;
    alnum.chars().skip(start).take(16).collect()
}

fn sql_escape(value: &str) -> String {
    value.replace('\'', "''")
}

fn build_full_cxf_fixture() -> (Value, Value) {
    let es = generate_key(PasskeyAlgorithm::Es256).unwrap();
    let ed = generate_key(PasskeyAlgorithm::EdDsa).unwrap();
    let es_key = pkcs8_b64u_from_der(es.pkcs8_der.as_slice());
    let ed_key = pkcs8_b64u_from_der(ed.pkcs8_der.as_slice());
    let es_cred_id = b64u_encode(b"github-passkey-credential-es256-01");
    let ed_cred_id = b64u_encode(b"eddsa-passkey-credential-02");
    let user_handle = b64u_encode(b"alice-user-handle-0001");
    let account_main = b64u_encode(b"account-main");
    let account_second = b64u_encode(b"account-second");
    let collection_id = b64u_encode(b"collection-work");

    let fixture = json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "passwordsexport.apple.com",
        "exporterDisplayName": "Apple Passwords",
        "timestamp": 1_766_000_000u64,
        "accounts": [
            {
                "id": account_main,
                "username": "alice",
                "email": "alice@example.com",
                "fullName": "Alice Example",
                "collections": [
                    {
                        "id": collection_id,
                        "creationAt": 1_765_000_000u64,
                        "modifiedAt": 1_765_000_100u64,
                        "title": "Work Accounts",
                        "subtitle": "Work logins",
                        "items": [{"item": "item-login", "account": account_main}]
                    }
                ],
                "items": [
                    {
                        "id": "item-login",
                        "creationAt": 1_765_000_000u64,
                        "modifiedAt": 1_765_000_001u64,
                        "title": "GitHub Login",
                        "subtitle": "Work GitHub account",
                        "favorite": true,
                        "scope": {"urls": ["https://github.com"], "androidApps": []},
                        "tags": ["work", "dev"],
                        "credentials": [
                            {
                                "type": "basic-auth",
                                "username": {"id": "u1", "fieldType": "string", "value": "alice", "label": "Username"},
                                "password": {"id": "p1", "fieldType": "concealed-string", "value": PASSWORD, "label": "Password"}
                            },
                            {
                                "type": "totp",
                                "secret": TOTP_SECRET,
                                "period": 30,
                                "digits": 6,
                                "algorithm": "sha256",
                                "issuer": "GitHub",
                                "username": "alice@example.com"
                            }
                        ]
                    },
                    {
                        "id": "item-passkey-es",
                        "creationAt": 1_765_000_002u64,
                        "modifiedAt": 1_765_000_003u64,
                        "title": "WebAuthn.io",
                        "scope": {"urls": ["https://webauthn.io"], "androidApps": []},
                        "credentials": [
                            {
                                "type": "passkey",
                                "credentialId": es_cred_id,
                                "rpId": "webauthn.io",
                                "username": "alice",
                                "userName": "alice",
                                "userDisplayName": "Alice Example",
                                "userHandle": user_handle,
                                "key": es_key,
                                "backupEligible": true,
                                "backupState": false
                            },
                            {
                                "type": "note",
                                "content": {"fieldType": "string", "value": NOTE_SECRET, "label": "Recovery note"}
                            },
                            {
                                "type": "custom-fields",
                                "label": "Extra",
                                "fields": [
                                    {"id": "cf1", "fieldType": "concealed-string", "value": CUSTOM_SECRET, "label": "API Token"},
                                    {"id": "cf2", "fieldType": "string", "value": "eu-west-1", "label": "Region"}
                                ]
                            }
                        ]
                    },
                    {
                        "id": "item-passkey-ed",
                        "creationAt": 1_765_000_004u64,
                        "modifiedAt": 1_765_000_005u64,
                        "title": "EdDSA RP",
                        "scope": {"urls": ["https://edd.example.com"], "androidApps": []},
                        "credentials": [
                            {
                                "type": "passkey",
                                "credentialId": ed_cred_id,
                                "rpId": "edd.example.com",
                                "username": "alice",
                                "userName": "alice",
                                "userDisplayName": "Alice Example",
                                "userHandle": user_handle,
                                "key": ed_key,
                                "backupEligible": false,
                                "backupState": true
                            }
                        ]
                    }
                ]
            },
            {
                "id": account_second,
                "username": "bob",
                "email": "bob@example.com",
                "fullName": "Bob Example",
                "collections": [],
                "items": [
                    {
                        "id": "item-bitwarden-style",
                        "creationAt": 1_765_000_010u64,
                        "modifiedAt": 1_765_000_011u64,
                        "title": "Bitwarden Style Note",
                        "credentials": [
                            {
                                "type": "note",
                                "content": {"fieldType": "string", "value": SECOND_NOTE_SECRET, "label": "Note"}
                            }
                        ]
                    }
                ]
            }
        ],
        // Apple/Bitwarden 风格顶层扁平镜像；导入器必须按 id 去重，不产生重复条目。
        "collections": [],
        "items": [
            {
                "id": "item-login",
                "title": "GitHub Login",
                "credentials": []
            }
        ]
    });
    let keys = json!({
        "es_cred_id": es_cred_id,
        "ed_cred_id": ed_cred_id,
        "es_key": es_key,
        "ed_key": ed_key,
        "es_public_raw": es.public_key_raw,
        "ed_public_raw": ed.public_key_raw,
    });
    (fixture, keys)
}

#[test]
fn db22_cxf_roundtrip_apple_bitwarden_lossless_and_blob_invariants() {
    let vault = TestVault::new("db22-roundtrip");
    let (fixture, keys) = build_full_cxf_fixture();
    let fixture_json = serde_json::to_string(&fixture).unwrap();
    let now = 1_766_000_100_000i64;

    let imported = import_cxf(&vault.db, &vault.cold, &fixture_json, None, now).unwrap();
    assert_eq!(imported.accounts_imported, 2);
    assert_eq!(imported.items_imported, 4);
    assert_eq!(imported.passkeys_imported, 2);
    assert_eq!(imported.passwords_imported, 1);
    assert_eq!(imported.totp_imported, 1);
    assert_eq!(imported.notes_imported, 2);
    assert_eq!(imported.custom_fields_imported, 2);
    assert_eq!(imported.entities_created, 4);
    assert_eq!(vault.count("SELECT COUNT(*) FROM entities;"), 4);
    assert_eq!(vault.count("SELECT COUNT(*) FROM passkeys;"), 2);
    assert_eq!(audit_count(&vault.db, "cxf_import"), 1);

    // blob_kind = 6 / AVPK1\0 头 + 冷块不含 SQL 明文。
    let records = list_passkeys(&vault.db, None, None).unwrap();
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(
            passkey_blob_kind(&vault.cold, &record.private_key_blob_id).unwrap(),
            PASSKEY_BLOB_KIND
        );
        let payload = vault.cold.get(&record.private_key_blob_id).unwrap();
        assert!(payload.starts_with(b"AVPK1\0"));
        assert_eq!(payload[7], 6);
    }

    // 私钥零入 SQL / 审计链 / FTS5。
    let es_key = keys["es_key"].as_str().unwrap();
    let ed_key = keys["ed_key"].as_str().unwrap();
    for secret in [es_key, ed_key] {
        let escaped = sql_escape(secret);
        let token = fts_safe_token(secret);
        assert!(token.len() >= 12);
        let fts_hits = vault.count(&format!(
            "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{token}';"
        ));
        assert_eq!(fts_hits, 0, "entities_fts 不得命中 Passkey 私钥");
        assert_eq!(
            vault.count(&format!(
                "SELECT COUNT(*) FROM entities WHERE attributes_json LIKE '%{escaped}%' \
                 OR display_name LIKE '%{escaped}%' OR tags_json LIKE '%{escaped}%';"
            )),
            0
        );
        assert_eq!(
            vault.count(&format!(
                "SELECT COUNT(*) FROM passkeys WHERE rp_id LIKE '%{escaped}%' \
                 OR user_name LIKE '%{escaped}%' OR credential_id_b64u LIKE '%{escaped}%';"
            )),
            0
        );
        assert_eq!(
            vault.count(&format!(
                "SELECT COUNT(*) FROM audit_chain_events WHERE summary_json LIKE '%{escaped}%';"
            )),
            0
        );
    }
    // 密码 / TOTP / 笔记 / 自定义隐藏值同样不得进入 SQL 明文。
    for plain in [PASSWORD, TOTP_SECRET, NOTE_SECRET, CUSTOM_SECRET, SECOND_NOTE_SECRET] {
        let escaped = sql_escape(plain);
        assert_eq!(
            vault.count(&format!(
                "SELECT COUNT(*) FROM entities WHERE attributes_json LIKE '%{escaped}%' \
                 OR display_name LIKE '%{escaped}%' OR tags_json LIKE '%{escaped}%';"
            )),
            0,
            "SQL 实体表泄露明文: {plain}"
        );
        assert_eq!(
            vault.count(&format!(
                "SELECT COUNT(*) FROM audit_chain_events WHERE summary_json LIKE '%{escaped}%';"
            )),
            0
        );
    }

    // 导入后的 Passkey 必须能真正签名并由原公钥独立验真。
    let es_record = records
        .iter()
        .find(|r| r.credential_id_b64u == keys["es_cred_id"].as_str().unwrap())
        .unwrap();
    let ed_record = records
        .iter()
        .find(|r| r.credential_id_b64u == keys["ed_cred_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(es_record.cose_alg, COSE_ALG_ES256);
    assert_eq!(ed_record.cose_alg, COSE_ALG_EDDSA);

    let es_assertion = sign_assertion_for_passkey(
        &vault.db,
        &vault.cold,
        &SignAssertionInput {
            passkey_id: es_record.id.clone(),
            origin: "https://webauthn.io".to_string(),
            rp_id: Some("webauthn.io".to_string()),
            challenge: "challenge-es-1".to_string(),
            user_present: true,
            user_verified: true,
        },
        now + 500,
    )
    .unwrap();
    assert_eq!(es_assertion.sign_count, 1);
    let auth_data = b64u_decode(&es_assertion.authenticator_data_b64u).unwrap();
    let client_data = b64u_decode(&es_assertion.client_data_json_b64u).unwrap();
    assert_eq!(auth_data.len(), 37);
    assert_eq!(&auth_data[..32], &anchor_vault_lib::passkey::crypto::sha256_32(b"webauthn.io"));
    assert_eq!(auth_data[32], 0x01 | 0x04 | 0x08); // UP|UV|BE
    assert_eq!(&auth_data[33..37], &1u32.to_be_bytes());
    let client_json: Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(client_json["type"], "webauthn.get");
    assert_eq!(client_json["challenge"], "challenge-es-1");
    assert_eq!(client_json["origin"], "https://webauthn.io");
    let input = assertion_signature_input(&auth_data, &client_data);
    let sig = b64u_decode(&es_assertion.signature_b64u).unwrap();
    let es_pub: Vec<u8> = serde_json::from_value(keys["es_public_raw"].clone()).unwrap();
    verify_signature(PasskeyAlgorithm::Es256, &es_pub, &input, &sig).unwrap();

    let es_assertion2 = sign_assertion_for_passkey(
        &vault.db,
        &vault.cold,
        &SignAssertionInput {
            passkey_id: es_record.id.clone(),
            origin: "https://login.webauthn.io".to_string(),
            rp_id: None,
            challenge: "challenge-es-2".to_string(),
            user_present: true,
            user_verified: true,
        },
        now + 600,
    )
    .unwrap();
    assert_eq!(es_assertion2.sign_count, 2);
    assert!(es_assertion2.audit_seq > es_assertion.audit_seq);

    let ed_assertion = sign_assertion_for_passkey(
        &vault.db,
        &vault.cold,
        &SignAssertionInput {
            passkey_id: ed_record.id.clone(),
            origin: "https://edd.example.com".to_string(),
            rp_id: Some("edd.example.com".to_string()),
            challenge: "challenge-ed-1".to_string(),
            user_present: true,
            user_verified: true,
        },
        now + 700,
    )
    .unwrap();
    assert_eq!(ed_assertion.sign_count, 1);
    assert_eq!(ed_assertion.flags, 0x01 | 0x04 | 0x10); // UP|UV|BS
    let ed_auth = b64u_decode(&ed_assertion.authenticator_data_b64u).unwrap();
    let ed_client = b64u_decode(&ed_assertion.client_data_json_b64u).unwrap();
    let ed_input = assertion_signature_input(&ed_auth, &ed_client);
    let ed_sig = b64u_decode(&ed_assertion.signature_b64u).unwrap();
    let ed_pub: Vec<u8> = serde_json::from_value(keys["ed_public_raw"].clone()).unwrap();
    verify_signature(PasskeyAlgorithm::EdDsa, &ed_pub, &ed_input, &ed_sig).unwrap();

    let stored_count = vault.count(&format!(
        "SELECT sign_count FROM passkeys WHERE id = '{}';",
        es_record.id
    ));
    assert_eq!(stored_count, 2);
    assert_eq!(
        vault.count(&format!(
            "SELECT COUNT(*) FROM passkeys WHERE id = '{}' AND last_used_at IS NOT NULL;",
            es_record.id
        )),
        1
    );

    // 加密导出：口令非空、归档零明文。
    let exported1 = export_cxf(&vault.db, &vault.cold, "temp-export-pass-2026", now + 1_000).unwrap();
    assert!(is_encrypted_cxf_envelope(&exported1.encrypted_archive));
    assert_eq!(exported1.accounts_exported, 2);
    assert_eq!(exported1.items_exported, 4);
    assert_eq!(exported1.passkeys_exported, 2);
    assert_eq!(audit_count(&vault.db, "cxf_export"), 1);
    for secret in [
        PASSWORD,
        TOTP_SECRET,
        NOTE_SECRET,
        CUSTOM_SECRET,
        SECOND_NOTE_SECRET,
        es_key,
        ed_key,
    ] {
        assert!(
            !exported1.encrypted_archive.contains(secret),
            "加密 CXF 归档泄露明文: {secret}"
        );
    }
    assert!(export_cxf(&vault.db, &vault.cold, "   ", now + 1_100).is_err());

    let decrypted1 =
        decrypt_cxf_envelope(&exported1.encrypted_archive, "temp-export-pass-2026").unwrap();
    let doc1: Value = serde_json::from_str(decrypted1.as_str()).unwrap();
    assert_eq!(doc1["version"], json!({"major": 1, "minor": 0}));
    assert_eq!(doc1["exporter"], "Anchor Vault");
    assert!(doc1["accounts"].as_array().unwrap().len() == 2);
    assert_eq!(doc1["items"].as_array().unwrap().len(), 4);
    assert_eq!(doc1["collections"].as_array().unwrap().len(), 1);

    let login_item = find_item(&doc1, "item-login");
    assert_eq!(find_credential(login_item, "basic-auth")["password"]["value"], PASSWORD);
    assert_eq!(find_credential(login_item, "basic-auth")["username"]["value"], "alice");
    assert_eq!(find_credential(login_item, "totp")["secret"], TOTP_SECRET);
    assert_eq!(find_credential(login_item, "totp")["algorithm"], "sha256");
    assert_eq!(login_item["tags"], json!(["work", "dev"]));
    assert_eq!(login_item["scope"]["urls"], json!(["https://github.com"]));

    let passkey_item1 = find_item(&doc1, "item-passkey-es");
    let exported_pk = find_credential(passkey_item1, "passkey");
    assert_eq!(exported_pk["credentialId"], keys["es_cred_id"]);
    assert_eq!(exported_pk["rpId"], "webauthn.io");
    assert_eq!(exported_pk["key"], es_key);
    assert_eq!(exported_pk["backupEligible"], true);
    assert_eq!(exported_pk["backupState"], false);
    assert_eq!(
        find_credential(passkey_item1, "note")["content"]["value"],
        NOTE_SECRET
    );
    let exported_custom = find_credential(passkey_item1, "custom-fields");
    assert_eq!(exported_custom["fields"][0]["value"], CUSTOM_SECRET);
    assert_eq!(exported_custom["fields"][1]["value"], "eu-west-1");
    let passkey_item_ed = find_item(&doc1, "item-passkey-ed");
    let exported_ed = find_credential(passkey_item_ed, "passkey");
    assert_eq!(exported_ed["key"], ed_key);
    assert_eq!(exported_ed["backupEligible"], false);
    assert_eq!(exported_ed["backupState"], true);
    assert_eq!(
        find_credential(find_item(&doc1, "item-bitwarden-style"), "note")["content"]["value"],
        SECOND_NOTE_SECRET
    );

    // 解密后的导出再导入到全新金库 -> 再次导出必须 accounts/collections/items 100% 无损一致。
    let vault2 = TestVault::new("db22-roundtrip-2");
    let imported2 = import_cxf(
        &vault2.db,
        &vault2.cold,
        &exported1.encrypted_archive,
        Some("temp-export-pass-2026"),
        1_766_000_200_000,
    )
    .unwrap();
    assert_eq!(imported2.accounts_imported, 2);
    assert_eq!(imported2.items_imported, 4);
    assert_eq!(imported2.passkeys_imported, 2);
    assert_eq!(imported2.passwords_imported, 1);
    assert_eq!(imported2.totp_imported, 1);
    assert_eq!(imported2.notes_imported, 2);
    assert_eq!(imported2.custom_fields_imported, 2);
    assert_eq!(list_passkeys(&vault2.db, None, None).unwrap().len(), 2);

    let exported2 = export_cxf(
        &vault2.db,
        &vault2.cold,
        "second-export-pass-2026",
        1_766_000_300_000,
    )
    .unwrap();
    let decrypted2 =
        decrypt_cxf_envelope(&exported2.encrypted_archive, "second-export-pass-2026").unwrap();
    let doc2: Value = serde_json::from_str(decrypted2.as_str()).unwrap();
    assert_eq!(doc1["accounts"], doc2["accounts"], "CXF accounts 必须 100% 无损");
    assert_eq!(doc1["collections"], doc2["collections"]);
    assert_eq!(doc1["items"], doc2["items"]);
}

#[test]
fn adv13_origin_public_suffix_and_sign_count_guard() {
    use anchor_vault_lib::passkey::origin::{validate_origin_for_rp_id, validate_rp_id};

    for bad_rp in [
        "com", "org", "net", "gov", "edu", "app", "dev", "io", "co.uk", "github.io",
        "*.github.com", "127.0.0.1", "[::1]",
    ] {
        assert!(validate_rp_id(bad_rp).is_err(), "public suffix/IP rp_id 必须拒绝: {bad_rp}");
    }
    for (origin, rp) in [
        ("https://evil-github.com", "github.com"),
        ("https://github.com.evil.com", "github.com"),
        ("https://github.com@evil.com", "github.com"),
        ("https://10.0.0.1", "localhost"),
        ("http://example.com", "example.com"),
        ("https://github.com", "co.uk"),
        ("https://github.io", "github.io"),
    ] {
        assert!(
            validate_origin_for_rp_id(origin, rp).is_err(),
            "跨站伪造必须拒绝: {origin} / {rp}"
        );
    }

    let vault = TestVault::new("adv13-origin");
    let now = 1_766_000_000_000i64;
    let input = CreatePasskeyInput {
        entity_id: None,
        rp_id: "github.com".to_string(),
        rp_name: "GitHub".to_string(),
        user_handle_b64u: Some(b64u_encode(b"adv13-handle")),
        user_name: "alice".to_string(),
        cose_alg: COSE_ALG_ES256,
        backup_eligible: true,
        backup_state: false,
        aaguid: Some("00112233-4455-6677-8899-aabbccddeeff".to_string()),
        transports: vec!["internal".to_string(), "hybrid".to_string()],
        origin: Some("https://github.com".to_string()),
    };
    let record = create_passkey(&vault.db, &vault.cold, &input, now).unwrap();
    assert!(record.entity_id.is_some());
    let entity_id = record.entity_id.clone().unwrap();
    assert_eq!(
        vault.count(&format!(
            "SELECT COUNT(*) FROM entities WHERE id = '{entity_id}' AND entity_type = 'platform_account';"
        )),
        1
    );
    assert_eq!(passkey_blob_kind(&vault.cold, &record.private_key_blob_id).unwrap(), 6);

    let filtered = list_passkeys(&vault.db, Some(&entity_id), Some("github.com")).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(list_passkeys(&vault.db, None, Some("example.com")).unwrap().len(), 0);
    assert!(list_passkeys(&vault.db, Some("ent_missing"), None).unwrap().is_empty());

    // 非法 rp_id / origin 创建立即拒绝。
    let mut bad_create = input.clone();
    bad_create.rp_id = "co.uk".to_string();
    bad_create.origin = None;
    let err = create_passkey(&vault.db, &vault.cold, &bad_create, now).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("ADV_13_ORIGIN_REJECTED"));
    let mut bad_origin = input.clone();
    bad_origin.origin = Some("https://github.com@evil.com".to_string());
    let err = create_passkey(&vault.db, &vault.cold, &bad_origin, now).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("ADV_13_ORIGIN_REJECTED"));

    let audit_before = vault.count("SELECT COUNT(*) FROM audit_chain_events;");
    for (origin, rp) in [
        ("https://evil-github.com", Some("github.com")),
        ("https://github.com.evil.com", None),
        ("https://github.com@evil.com", None),
        ("http://github.com", None),
        ("https://github.com", Some("co.uk")),
        ("https://gist.github.com", Some("gist.github.com")),
    ] {
        let err = sign_assertion_for_passkey(
            &vault.db,
            &vault.cold,
            &SignAssertionInput {
                passkey_id: record.id.clone(),
                origin: origin.to_string(),
                rp_id: rp.map(str::to_string),
                challenge: "adv13-challenge".to_string(),
                user_present: true,
                user_verified: true,
            },
            now + 10,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed, "{origin}/{rp:?}");
        assert!(err.detail.unwrap_or_default().contains("ADV_13_ORIGIN_REJECTED"));
    }
    assert_eq!(
        vault.count(&format!(
            "SELECT sign_count FROM passkeys WHERE id = '{}';",
            record.id
        )),
        0,
        "被拒断言不得递增 sign_count"
    );
    assert_eq!(vault.count("SELECT COUNT(*) FROM audit_chain_events;"), audit_before);

    // 合法子域断言成功，sign_count 严格单调递增 + 审计链写入。
    let a1 = sign_assertion_for_passkey(
        &vault.db,
        &vault.cold,
        &SignAssertionInput {
            passkey_id: record.id.clone(),
            origin: "https://login.github.com".to_string(),
            rp_id: Some("github.com".to_string()),
            challenge: "c1".to_string(),
            user_present: true,
            user_verified: true,
        },
        now + 100,
    )
    .unwrap();
    let a2 = sign_assertion_for_passkey(
        &vault.db,
        &vault.cold,
        &SignAssertionInput {
            passkey_id: record.id.clone(),
            origin: "https://github.com".to_string(),
            rp_id: None,
            challenge: "c2".to_string(),
            user_present: true,
            user_verified: true,
        },
        now + 200,
    )
    .unwrap();
    assert_eq!(a1.sign_count, 1);
    assert_eq!(a2.sign_count, 2);
    assert!(a2.audit_seq > a1.audit_seq);
    assert_eq!(
        vault.count(&format!(
            "SELECT sign_count FROM passkeys WHERE id = '{}';",
            record.id
        )),
        2
    );
    assert_eq!(
        vault.count(&format!(
            "SELECT COUNT(*) FROM passkeys WHERE id = '{}' AND last_used_at IS NOT NULL;",
            record.id
        )),
        1
    );
    assert_eq!(audit_count(&vault.db, "passkey_sign_assertion"), 2);
}

fn minimal_passkey_package(
    credential_id: &str,
    rp_id: &str,
    key_b64u: &str,
    password: Option<&str>,
) -> Value {
    let mut credentials = vec![json!({
        "type": "passkey",
        "credentialId": credential_id,
        "rpId": rp_id,
        "username": "rollback-user",
        "userName": "rollback-user",
        "userDisplayName": "Rollback User",
        "userHandle": b64u_encode(b"rollback-handle"),
        "key": key_b64u,
        "backupEligible": true,
        "backupState": false
    })];
    if let Some(password) = password {
        credentials.push(json!({
            "type": "basic-auth",
            "username": {"fieldType": "string", "value": "rollback-user"},
            "password": {"fieldType": "concealed-string", "value": password}
        }));
    }
    json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "export.example.com",
        "exporterDisplayName": "Test Exporter",
        "timestamp": 1_766_000_000u64,
        "accounts": [{
            "id": b64u_encode(b"rollback-account"),
            "username": "rollback-user",
            "email": "rollback@example.com",
            "fullName": "Rollback User",
            "collections": [],
            "items": [{
                "id": "item-rollback",
                "title": "Rollback Item",
                "scope": {"urls": [format!("https://{rp_id}")], "androidApps": []},
                "credentials": credentials
            }]
        }]
    })
}

#[test]
fn db22_malformed_and_tampered_cxf_import_rolls_back_atomically() {
    let vault = TestVault::new("db22-rollback");
    let now = 1_766_000_000_000i64;

    let baseline_key = generate_key(PasskeyAlgorithm::Es256).unwrap();
    let baseline_key_b64 = pkcs8_b64u_from_der(baseline_key.pkcs8_der.as_slice());
    let baseline_cred_id = b64u_encode(b"rollback-baseline-credential");
    let baseline = minimal_passkey_package(
        &baseline_cred_id,
        "rollback.example.com",
        &baseline_key_b64,
        Some("baseline passphrase 2026"),
    );
    let baseline_outcome =
        import_cxf(&vault.db, &vault.cold, &baseline.to_string(), None, now).unwrap();
    assert_eq!(baseline_outcome.passkeys_imported, 1);
    let baseline_snapshot = vault.snapshot();
    let assert_unchanged = |label: &str| {
        assert_eq!(
            vault.snapshot(),
            baseline_snapshot,
            "失败导入必须 100% 原子回滚并零冷块残留: {label}"
        );
    };

    // 1) 加密信封 1 字节篡改 -> AEAD 认证失败。
    let encrypted = encrypt_cxf_json(&baseline.to_string(), "rollback-export-pass").unwrap();
    let mut envelope: Value = serde_json::from_str(&encrypted).unwrap();
    let sealed = envelope["sealed_b64"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = sealed.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
    envelope["sealed_b64"] = Value::String(chars.into_iter().collect());
    let tampered = serde_json::to_string(&envelope).unwrap();
    let err = import_cxf(
        &vault.db,
        &vault.cold,
        &tampered,
        Some("rollback-export-pass"),
        now + 10,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("CXF_ENVELOPE_AUTH_FAILED"));
    assert_unchanged("tampered-1-byte");

    let wrong_pass = import_cxf(&vault.db, &vault.cold, &encrypted, Some("wrong"), now + 11)
        .unwrap_err();
    assert_eq!(wrong_pass.code, IpcErrorCode::ValidationFailed);
    assert_unchanged("wrong-passphrase");

    // 2) 非法 JSON。
    let err = import_cxf(&vault.db, &vault.cold, "{not-json", None, now + 20).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("CXF_JSON_INVALID"));
    assert_unchanged("malformed-json");

    // 3) 不支持的 cose_alg。
    let mut unsupported_alg = baseline.clone();
    unsupported_alg["accounts"][0]["items"][0]["credentials"][0]["credentialId"] =
        Value::String(b64u_encode(b"unsupported-alg-credential"));
    unsupported_alg["accounts"][0]["items"][0]["credentials"][0]["coseAlg"] = json!(-257);
    let err = import_cxf(&vault.db, &vault.cold, &unsupported_alg.to_string(), None, now + 30)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("CXF_PASSKEY_ALG_UNSUPPORTED"));
    assert_unchanged("unsupported-cose-alg");

    // 4) 畸形 PKCS#8 私钥。
    let mut malformed_key = baseline.clone();
    malformed_key["accounts"][0]["items"][0]["credentials"][0]["credentialId"] =
        Value::String(b64u_encode(b"malformed-key-credential"));
    malformed_key["accounts"][0]["items"][0]["credentials"][0]["key"] =
        Value::String(b64u_encode(b"this-is-not-a-pkcs8-private-key"));
    let err = import_cxf(&vault.db, &vault.cold, &malformed_key.to_string(), None, now + 40)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("CXF_PKCS8_INVALID"));
    assert_unchanged("malformed-pkcs8");

    // 5) 非法公共后缀 rp_id。
    let mut public_suffix = baseline.clone();
    public_suffix["accounts"][0]["items"][0]["credentials"][0]["credentialId"] =
        Value::String(b64u_encode(b"public-suffix-credential"));
    public_suffix["accounts"][0]["items"][0]["credentials"][0]["rpId"] = Value::String("github.io".into());
    let err = import_cxf(&vault.db, &vault.cold, &public_suffix.to_string(), None, now + 50)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("ADV_13_ORIGIN_REJECTED"));
    assert_unchanged("public-suffix-rp-id");

    // 6) 多条目包：第一条目合法（已写冷块），第二条目畸形 TOTP -> 整包回滚 + 新建冷块清理。
    let second_key = generate_key(PasskeyAlgorithm::Es256).unwrap();
    let second_key_b64 = pkcs8_b64u_from_der(second_key.pkcs8_der.as_slice());
    let mut multi = minimal_passkey_package(
        &b64u_encode(b"multi-item-rollback-credential"),
        "rollback2.example.com",
        &second_key_b64,
        Some("unique rollback password never persisted 778899"),
    );
    multi["accounts"][0]["items"][0]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type": "totp",
            "secret": "NOT!BASE32!SECRET",
            "period": 30,
            "digits": 6,
            "algorithm": "sha1"
        }));
    let err = import_cxf(&vault.db, &vault.cold, &multi.to_string(), None, now + 60).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err.detail.unwrap_or_default().contains("CXF_TOTP_SECRET_INVALID"));
    assert_unchanged("multi-item-atomic-rollback");

    // 7) DB 事务内冲突（重复 credentialId）发生在冷块准备之后 -> 回滚并清理新冷块。
    let mut conflicting = minimal_passkey_package(
        &baseline_cred_id,
        "conflict.example.com",
        &second_key_b64,
        Some("another unique password never persisted 445566"),
    );
    conflicting["accounts"][0]["items"][0]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type": "note",
            "content": {"fieldType": "string", "value": "unique conflict note 112233"}
        }));
    let err = import_cxf(&vault.db, &vault.cold, &conflicting.to_string(), None, now + 70)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Conflict);
    assert_unchanged("db-conflict-rollback");
}

#[test]
fn adv13_immutable_fields_lock_and_delete_audits_before_destroy() {
    let vault = TestVault::new("adv13-immutable");
    let now = 1_766_000_000_000i64;
    let input = CreatePasskeyInput {
        entity_id: None,
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_handle_b64u: Some(b64u_encode(b"immutable-handle")),
        user_name: "immutable-user".to_string(),
        cose_alg: COSE_ALG_EDDSA,
        backup_eligible: true,
        backup_state: false,
        aaguid: Some("aaguid-immutable".to_string()),
        transports: vec!["usb".to_string()],
        origin: Some("https://example.com".to_string()),
    };
    let record = create_passkey(&vault.db, &vault.cold, &input, now).unwrap();
    let entity_id = record.entity_id.clone().unwrap();
    assert_eq!(passkey_blob_kind(&vault.cold, &record.private_key_blob_id).unwrap(), 6);

    // 不可变字段篡改必须被 Schema v11 BEFORE UPDATE 触发器拒绝。
    let immutability_cases = [
        ("backup_eligible", "1 - backup_eligible"),
        ("credential_id_b64u", "'tampered-credential-id'"),
        ("rp_id", "'evil.example.com'"),
        ("cose_alg", "-7"),
    ];
    for (field, expr) in immutability_cases {
        let sql = format!(
            "UPDATE passkeys SET {field} = {expr} WHERE id = '{}';",
            record.id
        );
        let err = vault.db.execute_batch(&sql).unwrap_err();
        assert!(
            err.to_string().contains("PASSKEY_IMMUTABLE_FIELD"),
            "字段 {field} 必须不可变: {err}"
        );
    }
    let after_tamper = list_passkeys(&vault.db, Some(&entity_id), Some("example.com")).unwrap();
    assert_eq!(after_tamper.len(), 1);
    assert_eq!(after_tamper[0].backup_eligible, true);
    assert_eq!(after_tamper[0].credential_id_b64u, record.credential_id_b64u);
    assert_eq!(after_tamper[0].rp_id, "example.com");
    assert_eq!(after_tamper[0].cose_alg, COSE_ALG_EDDSA);

    // 允许更新 backup_state（非锁死字段）。
    vault
        .db
        .execute_batch(&format!(
            "UPDATE passkeys SET backup_state = 1 - backup_state, updated_at = updated_at + 1 WHERE id = '{}';",
            record.id
        ))
        .unwrap();
    let after_state = list_passkeys(&vault.db, None, None).unwrap();
    assert_eq!(after_state[0].backup_state, true);

    // 先写审计链、后删记录并销毁无引用私钥冷块。
    let audit_before = audit_count(&vault.db, "passkey_delete");
    let blob_id = record.private_key_blob_id.clone();
    let deleted = delete_passkey(&vault.db, &vault.cold, &record.id, now + 100).unwrap();
    assert!(deleted.deleted);
    assert_eq!(deleted.passkey_id, record.id);
    assert_eq!(audit_count(&vault.db, "passkey_delete"), audit_before + 1);
    assert_eq!(
        vault.count(&format!(
            "SELECT COUNT(*) FROM audit_chain_events WHERE seq = {} AND action_kind = 'passkey_delete' AND target_id = '{}';",
            deleted.audit_seq, record.id
        )),
        1
    );
    assert!(list_passkeys(&vault.db, Some(&entity_id), None).unwrap().is_empty());
    assert!(
        vault.cold.stat(&blob_id).is_err(),
        "删除后无引用私钥冷块必须被销毁"
    );
    let err = delete_passkey(&vault.db, &vault.cold, &record.id, now + 200).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::NotFound);
}
