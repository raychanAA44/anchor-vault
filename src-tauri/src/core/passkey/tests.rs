use super::crypto::{
    assertion_signature_input, blob_header_kind, build_authenticator_data,
    build_client_data_json, b64u_encode, generate_key, infer_algorithm_from_pkcs8,
    public_key_raw_from_pkcs8, sign_assertion, spki_from_pkcs8, unwrap_private_key_blob,
    verify_signature, webauthn_flags, wrap_private_key_blob, PasskeyAlgorithm, FLAG_BE,
    FLAG_BS, FLAG_UP, FLAG_UV, PASSKEY_BLOB_KIND, PASSKEY_BLOB_MAGIC,
};
use super::cxf::{decrypt_cxf_envelope, encrypt_cxf_json, is_encrypted_cxf_envelope};
use super::origin::{validate_origin, validate_origin_for_rp_id, validate_rp_id};

#[test]
fn crypto_es256_and_eddsa_keygen_sign_and_independent_verify() {
    for alg in [PasskeyAlgorithm::Es256, PasskeyAlgorithm::EdDsa] {
        let generated = generate_key(alg).expect("keygen");
        assert_eq!(generated.algorithm, alg);
        assert_eq!(
            infer_algorithm_from_pkcs8(generated.pkcs8_der.as_slice()).unwrap(),
            alg
        );
        assert_eq!(
            spki_from_pkcs8(alg, generated.pkcs8_der.as_slice()).unwrap(),
            generated.spki_der
        );
        assert_eq!(
            public_key_raw_from_pkcs8(alg, generated.pkcs8_der.as_slice()).unwrap(),
            generated.public_key_raw
        );
        if alg == PasskeyAlgorithm::Es256 {
            assert_eq!(generated.public_key_raw.len(), 65);
            assert_eq!(generated.cose_public_key.first().copied(), Some(0xa5));
        } else {
            assert_eq!(generated.public_key_raw.len(), 32);
            assert_eq!(generated.cose_public_key.first().copied(), Some(0xa4));
        }

        let payload = wrap_private_key_blob(alg, generated.pkcs8_der.as_slice());
        assert_eq!(&payload[..6], PASSKEY_BLOB_MAGIC);
        assert_eq!(blob_header_kind(payload.as_slice()).unwrap(), PASSKEY_BLOB_KIND);
        let (unwrapped_alg, der) = unwrap_private_key_blob(payload.as_slice()).unwrap();
        assert_eq!(unwrapped_alg, alg);
        assert_eq!(der.as_slice(), generated.pkcs8_der.as_slice());

        // 1 byte 篡改必须被头部/长度或 PKCS#8 解析拒绝。
        let mut tampered = payload.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x5a;
        assert!(unwrap_private_key_blob(&tampered).is_err());

        let flags = webauthn_flags(true, true, true, false);
        assert_eq!(flags, FLAG_UP | FLAG_UV | FLAG_BE);
        assert_eq!(flags & FLAG_BS, 0);
        let auth_data = build_authenticator_data("webauthn.io", flags, 7);
        assert_eq!(auth_data.len(), 37);
        assert_eq!(&auth_data[32..33], &[flags]);
        assert_eq!(&auth_data[33..37], &7u32.to_be_bytes());
        let client_data = build_client_data_json("webauthn.get", "random-challenge", "https://webauthn.io");
        let input = assertion_signature_input(&auth_data, &client_data);
        let signature = sign_assertion(alg, der.as_slice(), &input).expect("sign");

        // 标准库独立验签（p256 / ed25519-dalek）。
        match alg {
            PasskeyAlgorithm::Es256 => {
                use p256::ecdsa::signature::Verifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let verifying = VerifyingKey::from_sec1_bytes(&generated.public_key_raw).unwrap();
                let sig = Signature::from_der(&signature).unwrap();
                verifying.verify(&input, &sig).unwrap();
            }
            PasskeyAlgorithm::EdDsa => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                let key_bytes: [u8; 32] = generated.public_key_raw.clone().try_into().unwrap();
                let verifying = VerifyingKey::from_bytes(&key_bytes).unwrap();
                let sig = Signature::from_slice(&signature).unwrap();
                verifying.verify(&input, &sig).unwrap();
            }
        }
        verify_signature(alg, &generated.public_key_raw, &input, &signature).unwrap();
        let mut bad_input = input.clone();
        bad_input[0] ^= 1;
        assert!(verify_signature(alg, &generated.public_key_raw, &bad_input, &signature).is_err());
        let mut bad_sig = signature.clone();
        bad_sig[0] ^= 1;
        assert!(verify_signature(alg, &generated.public_key_raw, &input, &bad_sig).is_err());

        // 畸形 PKCS#8 必须被拒。
        assert!(infer_algorithm_from_pkcs8(b"not-a-pkcs8-key").is_err());
        assert!(unwrap_private_key_blob(b"AVPK1\0").is_err());
    }
}

#[test]
fn adv13_origin_and_rp_id_matrix() {
    assert_eq!(validate_rp_id("GitHub.COM").unwrap(), "github.com");
    assert!(validate_rp_id("login.github.com").is_ok());
    assert!(validate_rp_id("user.github.io").is_ok());
    assert_eq!(validate_rp_id("localhost").unwrap(), "localhost");

    for bad_rp in [
        "",
        "com",
        "org",
        "net",
        "gov",
        "edu",
        "app",
        "dev",
        "io",
        "co.uk",
        "github.io",
        "pages.dev",
        "*.github.com",
        "https://github.com",
        "github.com/path",
        "github.com@evil.com",
        "127.0.0.1",
        "10.0.0.1",
        "[::1]",
        "foo..bar.com",
        "-bad.example.com",
        "bad-.example.com",
        "foo_bar.com",
    ] {
        assert!(validate_rp_id(bad_rp).is_err(), "rp_id 应被拒绝: {bad_rp}");
    }

    assert!(validate_origin_for_rp_id("https://github.com", "github.com").is_ok());
    assert!(validate_origin_for_rp_id("https://login.github.com", "github.com").is_ok());
    assert!(validate_origin_for_rp_id("https://example.com:8443", "example.com").is_ok());
    assert!(validate_origin_for_rp_id("http://localhost:5173", "localhost").is_ok());
    assert!(validate_origin_for_rp_id("https://localhost", "localhost").is_ok());

    for (origin, rp_id) in [
        ("https://evil-github.com", "github.com"),
        ("https://github.com.evil.com", "github.com"),
        ("https://notgithub.com", "github.com"),
        ("https://github.com@evil.com", "github.com"),
        ("https://evil.com/https://github.com", "github.com"),
        ("https://github.com/path", "github.com"),
        ("https://github.com?x=1", "github.com"),
        ("https://github.com#frag", "github.com"),
        ("https://10.0.0.1", "example.com"),
        ("https://127.0.0.1", "localhost"),
        ("https://[::1]", "localhost"),
        ("http://github.com", "github.com"),
        ("http://localhost.evil.com", "localhost"),
        ("http://127.0.0.1", "localhost"),
        ("ftp://github.com", "github.com"),
        ("https://github.com", "com"),
        ("https://github.com", "co.uk"),
        ("https://github.io", "github.io"),
        ("https://github.com", "evil-github.com"),
        ("https://sub.github.com", "sub.github.com.evil.com"),
        ("https://github.com:99999", "github.com"),
        ("https://github.com:abc", "github.com"),
    ] {
        assert!(
            validate_origin_for_rp_id(origin, rp_id).is_err(),
            "origin/rp_id 应被拒绝: {origin} / {rp_id}"
        );
    }
    assert!(validate_origin("https://EXAMPLE.com:443").is_ok());
}

#[test]
fn cxf_envelope_roundtrip_tamper_and_passphrase_rules() {
    let plaintext = r#"{"version":{"major":1,"minor":0},"accounts":[]}"#;
    let encrypted = encrypt_cxf_json(plaintext, "temp-export-pass-2026").expect("encrypt");
    assert!(is_encrypted_cxf_envelope(&encrypted));
    assert!(!encrypted.contains("accounts"));
    assert!(!encrypted.contains(&b64u_encode(plaintext.as_bytes())));
    let decrypted = decrypt_cxf_envelope(&encrypted, "temp-export-pass-2026").expect("decrypt");
    assert_eq!(decrypted.as_str(), plaintext);

    let wrong = decrypt_cxf_envelope(&encrypted, "wrong-pass").unwrap_err();
    assert_eq!(wrong.code, crate::ipc::IpcErrorCode::ValidationFailed);
    assert!(wrong.detail.unwrap_or_default().contains("CXF_ENVELOPE_AUTH_FAILED"));

    // 翻转 sealed_b64 中任意 1 字节字符必须触发 AEAD 认证失败。
    let mut value: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
    let sealed = value["sealed_b64"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = sealed.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
    value["sealed_b64"] = serde_json::Value::String(chars.into_iter().collect());
    let tampered = serde_json::to_string(&value).unwrap();
    let err = decrypt_cxf_envelope(&tampered, "temp-export-pass-2026").unwrap_err();
    assert!(err.detail.unwrap_or_default().contains("CXF_ENVELOPE_AUTH_FAILED"));

    assert!(encrypt_cxf_json(plaintext, "   ").is_err());
    assert!(decrypt_cxf_envelope(&encrypted, "").is_err());
    assert!(decrypt_cxf_envelope("not-json", "pass").is_err());
}

#[test]
fn cxf_2026_03_09_errata_unknown_enum_and_webauthn_l3_prf_roundtrip() {
    use crate::core::crypto::KEY_LEN;
    use crate::core::passkey::crypto::{generate_key, pkcs8_b64u_from_der, PasskeyAlgorithm};
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use serde_json::json;

    let base = std::env::temp_dir().join(format!(
        "av_cxf_errata_{}_{}",
        std::process::id(),
        crate::mail::parser::now_millis()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let db_key = [0x42u8; KEY_LEN];
    let cold_key = [0x43u8; KEY_LEN];
    let mut db = SqlCipherDb::open(&base.join("vault.db"), &db_key).unwrap();
    crate::core::storage::sqlcipher::apply_all(&mut db).unwrap();
    let cold = ColdStore::new(base.join("cold"), cold_key).unwrap();

    let generated = generate_key(PasskeyAlgorithm::Es256).unwrap();
    let pkcs8_b64u = pkcs8_b64u_from_der(&generated.pkcs8_der);
    let cxf_doc = json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "example.com",
        "exporterDisplayName": "ErrataTest",
        "timestamp": 1766000000,
        "accounts": [{
            "id": "YWNjdDE",
            "userName": "alice@example.com",
            "email": "alice@example.com",
            "collections": [],
            "items": [{
                "id": "aXRlbTE",
                "title": "Example Passkey",
                "credentials": [
                    {
                        "type": "passkey",
                        "credentialId": "Y3JlZDE",
                        "rpId": "example.com",
                        "userHandle": "dXNlcg",
                        "username": "alice@example.com",
                        "key": pkcs8_b64u,
                        "backupEligible": true,
                        "backupState": false,
                        "transports": [],
                        "prf": { "enabled": true, "evalFirstB64u": "AAAA" }
                    },
                    {
                        "type": "future-fido-extension-v2",
                        "unknownEnum": "quantum-token-2027",
                        "payload": { "x": 1 }
                    }
                ]
            }]
        }]
    });

    let imported = super::cxf::import_cxf(&db, &cold, &cxf_doc.to_string(), None, 1_766_000_000_000)
        .expect("import with unknown credential type + WebAuthn L3 prf must succeed");
    assert_eq!(imported.passkeys_imported, 1);

    let exported =
        super::cxf::export_cxf(&db, &cold, "errata-export-pass-2026", 1_766_000_001_000)
            .expect("export");
    let decrypted =
        decrypt_cxf_envelope(&exported.encrypted_archive, "errata-export-pass-2026")
            .expect("decrypt exported cxf");
    let parsed: serde_json::Value = serde_json::from_str(decrypted.as_str()).unwrap();
    let creds = parsed["accounts"][0]["items"][0]["credentials"]
        .as_array()
        .expect("credentials array");
    let pk_cred = creds
        .iter()
        .find(|c| c.get("type").and_then(|v| v.as_str()) == Some("passkey"))
        .expect("exported passkey");
    // CXF 2026-03-09 勘误：选填 transports 为空时省略；WebAuthn L3 prf 无损透传。
    assert!(pk_cred.get("transports").is_none());
    assert_eq!(pk_cred["prf"]["enabled"], json!(true));
    assert_eq!(pk_cred["prf"]["evalFirstB64u"], json!("AAAA"));
    // 未知凭据类型/枚举前向无损保留。
    assert!(creds
        .iter()
        .any(|c| c.get("type").and_then(|v| v.as_str()) == Some("future-fido-extension-v2")));

    let _ = std::fs::remove_dir_all(&base);
}
