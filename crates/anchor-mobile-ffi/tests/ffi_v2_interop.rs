//! WO-R7-01B · C-ABI v2 黑盒互操作验收（含 v1 向后兼容回归）。

use std::slice;
use std::time::Instant;

use anchor_mobile_ffi::autofill::{
    encode_autofill_index, AutofillEntry, AutofillIndexPayload,
};
use anchor_mobile_ffi::delta_verify::{
    aad_string, compute_delta_hash, signature_message, DeltaEnvelopeView, DELTA_FORMAT_VERSION,
};
use anchor_mobile_ffi::ffi::*;
use anchor_mobile_ffi::hkdf_derive::{derive_autofill_index_key, derive_autofill_key_salted};
use anchor_mobile_ffi::shamir::{
    combine_shares, crc32_ieee, decode_share, encode_share, gf_mul, parse_paper_card,
    split_secret, PAPER_CARD_HEADER, SHAMIR_MAGIC, SHAMIR_VERSION,
};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64U};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TEST_PREFIX: &str = "vault_r7_ffi";

fn fixture_secret() -> Vec<u8> {
    (0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(0x5a)).collect()
}

unsafe fn free_buffer(ptr: *mut u8, len: usize) {
    av_mobile_free_buffer(ptr, len);
}

unsafe fn take_json_buffer(ptr: *mut u8, len: usize) -> Value {
    assert!(!ptr.is_null());
    let bytes = slice::from_raw_parts(ptr, len).to_vec();
    av_mobile_free_buffer(ptr, len);
    serde_json::from_slice(&bytes).expect("json buffer")
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for idx in 0..BLOCK {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn manual_hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], len: usize) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let salt_bytes = match salt {
        Some(value) if !value.is_empty() => value,
        _ => &zero_salt,
    };
    let prk = hmac_sha256(salt_bytes, ikm);
    let mut okm = Vec::new();
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut input = block.clone();
        input.extend_from_slice(info);
        input.push(counter);
        block = hmac_sha256(&prk, &input).to_vec();
        okm.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(len);
    okm
}

fn b64u(input: &[u8]) -> String {
    B64U.encode(input)
}

fn disclosure_segment(salt: &str, name: &str, value: &Value) -> (String, String) {
    let raw = serde_json::to_vec(&json!([salt, name, value])).expect("disclosure json");
    let segment = b64u(&raw);
    let digest = b64u(&Sha256::digest(segment.as_bytes()));
    (segment, digest)
}

fn make_sd_jwt_with_digests(
    disclosures: &[(String, String)],
    expected_digests: &[String],
    alg: &str,
    with_kb: bool,
) -> String {
    let header = b64u(br#"{"alg":"ES256","typ":"sd+jwt"}"#);
    let payload = serde_json::to_vec(&json!({
        "sub": "subject-fixture",
        "_sd_alg": alg,
        "_sd": expected_digests,
    }))
    .expect("payload json");
    let mut token = format!("{header}.{}.sig~", b64u(&payload));
    for (segment, _) in disclosures {
        token.push_str(segment);
        token.push('~');
    }
    if with_kb {
        let kb_header = b64u(br#"{"alg":"ES256","typ":"kb+jwt"}"#);
        let kb_payload = b64u(br#"{"aud":"https://verifier.invalid","nonce":"n1"}"#);
        token.push_str(&format!("{kb_header}.{kb_payload}.sig~"));
    }
    token
}

fn make_sd_jwt(disclosures: &[(String, String)], alg: &str, with_kb: bool) -> String {
    let digests: Vec<String> = disclosures.iter().map(|(_, d)| d.clone()).collect();
    make_sd_jwt_with_digests(disclosures, &digests, alg, with_kb)
}

fn make_autofill_payload() -> AutofillIndexPayload {
    AutofillIndexPayload {
        vault_id: "vault-r7-ffi".to_string(),
        generation: 7,
        exported_at_ms: 1_700_000_000_000,
        entries: vec![AutofillEntry {
            entity_id: "ent-ffi-1".to_string(),
            domain: "github.com".to_string(),
            title: "GitHub Fixture".to_string(),
            username: Some("fixture-user".to_string()),
            password: "fixture-only-password".to_string(),
            totp_secret: None,
            updated_at: 1_700_000_000_000,
        }],
    }
}

#[test]
fn ffi_version_and_null_or_bad_key_guards() {
    assert_eq!(av_mobile_ffi_version(), 2);
    unsafe {
        av_mobile_free_buffer(std::ptr::null_mut(), 0);
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;

        let code_null = av_autofill_query_domain_json(
            std::ptr::null(),
            0,
            b"v".as_ptr(),
            1,
            [0u8; 32].as_ptr(),
            32,
            b"github.com".as_ptr(),
            10,
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(code_null, AV_FFI_ERR_INVALID_ARGUMENT);

        let code_bad_key = av_autofill_query_domain_json(
            b"AVAF".as_ptr(),
            4,
            b"v".as_ptr(),
            1,
            [0u8; 16].as_ptr(),
            16,
            b"github.com".as_ptr(),
            10,
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(code_bad_key, AV_FFI_ERR_INVALID_ARGUMENT);
    }
}

#[test]
fn ffi_autofill_query_domain_roundtrip_and_zeroize_free() {
    let key = [0x88u8; 32];
    let payload = make_autofill_payload();
    let blob = encode_autofill_index(&payload, &key).expect("encode");

    unsafe {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let domain = b"app.github.com";
        let rc = av_autofill_query_domain_json(
            blob.as_ptr(),
            blob.len(),
            payload.vault_id.as_ptr(),
            payload.vault_id.len(),
            key.as_ptr(),
            key.len(),
            domain.as_ptr(),
            domain.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(rc, AV_FFI_OK);
        assert!(!out_ptr.is_null());
        assert!(out_len > 2);

        let parsed: Vec<AutofillEntry> =
            serde_json::from_slice(slice::from_raw_parts(out_ptr, out_len)).expect("json");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].password, "fixture-only-password");
        free_buffer(out_ptr, out_len);
    }
}

#[test]
fn ffi_delta_verify_envelope_positive_and_negative() {
    let sync_key = [0x19u8; 32];
    let signing = SigningKey::from_bytes(&[0x29u8; 32]);
    let pub_b64 = B64_STD.encode(signing.verifying_key().as_bytes());
    let vault_id = "vault-ffi-delta";
    let device_id = "dev-1";
    let seq = 3u64;
    let prev = "genesis";
    let nonce = [0x11u8; 24];
    let aad = aad_string(vault_id, device_id, seq, prev);
    let cipher = XChaCha20Poly1305::new_from_slice(&sync_key).expect("cipher");
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: b"{}",
                aad: aad.as_bytes(),
            },
        )
        .expect("enc");
    let mut sealed = Vec::with_capacity(24 + ct.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ct);

    let mut env = DeltaEnvelopeView {
        format_version: DELTA_FORMAT_VERSION,
        vault_id: vault_id.to_string(),
        device_id: device_id.to_string(),
        device_name: "Desktop".to_string(),
        public_key_b64: pub_b64.clone(),
        seq_no: seq,
        prev_hash: prev.to_string(),
        created_at: 1_700_000_000_000,
        ciphertext_b64: B64_STD.encode(&sealed),
        delta_hash: String::new(),
        signature_b64: String::new(),
    };
    env.delta_hash = compute_delta_hash(&env, &sealed);
    let msg = signature_message(vault_id, device_id, seq, prev, &env.delta_hash);
    env.signature_b64 = B64_STD.encode(signing.sign(msg.as_bytes()).to_bytes());
    let json = serde_json::to_vec(&env).expect("json");

    unsafe {
        let ok_rc = av_delta_verify_envelope(
            json.as_ptr(),
            json.len(),
            vault_id.as_ptr(),
            vault_id.len(),
            device_id.as_ptr(),
            device_id.len(),
            seq,
            pub_b64.as_ptr(),
            pub_b64.len(),
        );
        assert_eq!(ok_rc, AV_FFI_OK);

        let bad_seq_rc = av_delta_verify_envelope(
            json.as_ptr(),
            json.len(),
            vault_id.as_ptr(),
            vault_id.len(),
            device_id.as_ptr(),
            device_id.len(),
            seq + 1,
            pub_b64.as_ptr(),
            pub_b64.len(),
        );
        assert_eq!(bad_seq_rc, AV_FFI_ERR_AUTH_OR_DECRYPT);
    }
}

#[test]
fn ffi_autofill_derive_index_key_matches_manual_hkdf_and_desktop_helper() {
    let dek = [0x22u8; 32];
    let mut out_key = [0xAAu8; 32];
    unsafe {
        let rc = av_autofill_derive_index_key(dek.as_ptr(), 32, out_key.as_mut_ptr(), 32);
        assert_eq!(rc, AV_FFI_OK);
    }
    let expected = manual_hkdf(&dek, None, b"av.v1.autofill", 32);
    assert_eq!(&out_key[..], &expected[..]);
    assert_eq!(&out_key[..], &derive_autofill_index_key(&dek)[..]);

    // 桌面 core/crypto.rs 带盐路径（salt = hkdf_salt）逐字节等价验证。
    let salt = [0x33u8; 16];
    let desktop_salted = derive_autofill_key_salted(&dek, &salt).expect("salted derive");
    let manual_salted = manual_hkdf(&dek, Some(&salt), b"av.v1.autofill", 32);
    assert_eq!(&desktop_salted[..], &manual_salted[..]);
    let mut direct = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), &dek)
        .expand(b"av.v1.autofill", &mut direct)
        .expect("hkdf");
    assert_eq!(&desktop_salted[..], &direct[..]);
    assert_ne!(&out_key[..], &direct[..]);
    assert_eq!(&out_key[..], &derive_autofill_key_salted(&dek, &[]).unwrap()[..]);
}

#[test]
fn ffi_autofill_derive_index_key_salted_matches_desktop_rfc5869_and_queries_index() {
    let dek = [0x22u8; 32];
    let hkdf_salt = [0x33u8; 16];
    let mut out_key = [0xAAu8; 32];
    unsafe {
        let rc = av_autofill_derive_index_key_salted(
            dek.as_ptr(),
            32,
            hkdf_salt.as_ptr(),
            hkdf_salt.len(),
            out_key.as_mut_ptr(),
            32,
        );
        assert_eq!(rc, AV_FFI_OK);
    }

    // 桌面 core/crypto.rs::derive_domain_key(root, hkdf_salt, "av.v1.autofill") 与 RFC 5869 手算对照。
    let desktop_salted = derive_autofill_key_salted(&dek, &hkdf_salt).expect("desktop salted");
    let manual_salted = manual_hkdf(&dek, Some(&hkdf_salt), b"av.v1.autofill", 32);
    let mut direct = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&hkdf_salt), &dek)
        .expand(b"av.v1.autofill", &mut direct)
        .expect("hkdf");
    assert_eq!(&out_key[..], &desktop_salted[..]);
    assert_eq!(&out_key[..], &manual_salted[..]);
    assert_eq!(&out_key[..], &direct[..]);
    assert_ne!(&out_key[..], &derive_autofill_index_key(&dek)[..]);

    // 空盐（salt_len == 0）允许 NULL 与非空指针两种形态，均与无盐 C-ABI 逐字节一致。
    let mut salt_less = [0u8; 32];
    unsafe {
        assert_eq!(
            av_autofill_derive_index_key(dek.as_ptr(), 32, salt_less.as_mut_ptr(), 32),
            AV_FFI_OK
        );
    }
    let mut out_empty_null = [0xAAu8; 32];
    let mut out_empty_nonnull = [0xAAu8; 32];
    unsafe {
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                std::ptr::null(),
                0,
                out_empty_null.as_mut_ptr(),
                32
            ),
            AV_FFI_OK
        );
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                hkdf_salt.as_ptr(),
                0,
                out_empty_nonnull.as_mut_ptr(),
                32
            ),
            AV_FFI_OK
        );
    }
    assert_eq!(&out_empty_null[..], &salt_less[..]);
    assert_eq!(&out_empty_nonnull[..], &salt_less[..]);
    assert_eq!(
        &out_empty_null[..],
        &derive_autofill_key_salted(&dek, &[]).unwrap()[..]
    );

    // 带盐派生 key 端到端加解密 autofill_index.enc 并命中查询。
    let payload = make_autofill_payload();
    let blob = encode_autofill_index(&payload, &out_key).expect("encode salted");
    unsafe {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let domain = b"app.github.com";
        let rc = av_autofill_query_domain_json(
            blob.as_ptr(),
            blob.len(),
            payload.vault_id.as_ptr(),
            payload.vault_id.len(),
            out_key.as_ptr(),
            out_key.len(),
            domain.as_ptr(),
            domain.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(rc, AV_FFI_OK);
        let hits: Vec<AutofillEntry> =
            serde_json::from_slice(slice::from_raw_parts(out_ptr, out_len)).expect("json");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].domain, "github.com");
        free_buffer(out_ptr, out_len);

        // 无盐 key 不得解出带盐索引。
        let mut wrong_ptr: *mut u8 = std::ptr::null_mut();
        let mut wrong_len: usize = 0;
        let wrong_rc = av_autofill_query_domain_json(
            blob.as_ptr(),
            blob.len(),
            payload.vault_id.as_ptr(),
            payload.vault_id.len(),
            salt_less.as_ptr(),
            salt_less.len(),
            domain.as_ptr(),
            domain.len(),
            &mut wrong_ptr,
            &mut wrong_len,
        );
        assert_eq!(wrong_rc, AV_FFI_ERR_AUTH_OR_DECRYPT);
        assert!(wrong_ptr.is_null());
    }
}

#[test]
fn ffi_autofill_derive_index_key_salted_guards_and_zeroizes_on_failure() {
    let dek = [0x22u8; 32];
    let salt = [0x33u8; 16];
    let too_long_salt = [0x34u8; 129];
    unsafe {
        // out 指针为空 / 长度非 32。
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                salt.as_ptr(),
                salt.len(),
                std::ptr::null_mut(),
                32
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        let mut wrong_len_out = [0xAAu8; 33];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                salt.as_ptr(),
                salt.len(),
                wrong_len_out.as_mut_ptr(),
                31
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(wrong_len_out, [0xAAu8; 33]);

        // ikm 空指针 / 长度非 32：失败时 out[0..32] 原地清零。
        let mut out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                std::ptr::null(),
                32,
                salt.as_ptr(),
                salt.len(),
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32]);

        out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                31,
                salt.as_ptr(),
                salt.len(),
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32]);

        out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                33,
                salt.as_ptr(),
                salt.len(),
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32]);

        // salt_len > 0 但 salt_ptr 为空，或 salt_len > 128。
        out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                std::ptr::null(),
                1,
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32]);

        out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                too_long_salt.as_ptr(),
                too_long_salt.len(),
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_ERR_SIZE_LIMIT
        );
        assert_eq!(out, [0u8; 32]);

        // 128B 上界允许。
        let max_salt = [0x35u8; 128];
        out = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key_salted(
                dek.as_ptr(),
                32,
                max_salt.as_ptr(),
                max_salt.len(),
                out.as_mut_ptr(),
                32
            ),
            AV_FFI_OK
        );
        assert_eq!(
            &out[..],
            &derive_autofill_key_salted(&dek, &max_salt).unwrap()[..]
        );
    }
}

#[test]
fn ffi_autofill_derive_key_encrypts_and_queries_index_in_milliseconds() {
    let dek = [0x44u8; 32];
    let mut key = [0u8; 32];
    unsafe {
        assert_eq!(
            av_autofill_derive_index_key(dek.as_ptr(), 32, key.as_mut_ptr(), 32),
            AV_FFI_OK
        );
    }
    let payload = make_autofill_payload();
    let blob = encode_autofill_index(&payload, &key).expect("encode");

    unsafe {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let domain = b"login.github.com";
        let started = Instant::now();
        let rc = av_autofill_query_domain_json(
            blob.as_ptr(),
            blob.len(),
            payload.vault_id.as_ptr(),
            payload.vault_id.len(),
            key.as_ptr(),
            key.len(),
            domain.as_ptr(),
            domain.len(),
            &mut out_ptr,
            &mut out_len,
        );
        let elapsed = started.elapsed();
        assert_eq!(rc, AV_FFI_OK);
        assert!(elapsed.as_millis() < 1000, "zero-argon2 query too slow: {elapsed:?}");
        let parsed: Vec<AutofillEntry> =
            serde_json::from_slice(slice::from_raw_parts(out_ptr, out_len)).expect("json");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].domain, "github.com");
        free_buffer(out_ptr, out_len);

        let wrong_dek = [0x45u8; 32];
        let mut wrong_key = [0u8; 32];
        assert_eq!(
            av_autofill_derive_index_key(wrong_dek.as_ptr(), 32, wrong_key.as_mut_ptr(), 32),
            AV_FFI_OK
        );
        let wrong_rc = av_autofill_query_domain_json(
            blob.as_ptr(),
            blob.len(),
            payload.vault_id.as_ptr(),
            payload.vault_id.len(),
            wrong_key.as_ptr(),
            wrong_key.len(),
            domain.as_ptr(),
            domain.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(wrong_rc, AV_FFI_ERR_AUTH_OR_DECRYPT);
    }
}

#[test]
fn ffi_shamir_split_recover_all_ten_combinations_and_tamper_guards() {
    let secret = fixture_secret();
    unsafe {
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = av_shamir_split_json(
            secret.as_ptr(),
            secret.len(),
            3,
            5,
            TEST_PREFIX.as_ptr(),
            TEST_PREFIX.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(rc, AV_FFI_OK);
        let split_json = take_json_buffer(out_ptr, out_len);
        assert_eq!(split_json["version"], SHAMIR_VERSION);
        assert_eq!(split_json["threshold"], 3);
        assert_eq!(split_json["total_shares"], 5);
        assert_eq!(split_json["vault_id_prefix"], TEST_PREFIX);
        let shares = split_json["shares"].as_array().expect("shares array");
        assert_eq!(shares.len(), 5);
        for (idx, share) in shares.iter().enumerate() {
            assert_eq!(share["version"], SHAMIR_VERSION);
            assert_eq!(share["threshold"], 3);
            assert_eq!(share["total_shares"], 5);
            assert_eq!(share["share_index"], idx + 1);
            assert_eq!(share["vault_id_prefix"], TEST_PREFIX);
            let card = share["paper_card"].as_str().expect("paper_card");
            assert!(card.starts_with(PAPER_CARD_HEADER));
            let lines: Vec<&str> = card.lines().collect();
            assert_eq!(lines[0], PAPER_CARD_HEADER);
            assert!(lines[1].starts_with(&format!("version: {SHAMIR_VERSION}")));
            assert!(lines[2].starts_with("threshold: 3"));
            assert!(lines[3].starts_with("total: 5"));
            assert!(lines[4].starts_with(&format!("index: {}", idx + 1)));
            assert!(lines[5].starts_with(&format!("vault_prefix: {TEST_PREFIX}")));
            assert!(lines[6].starts_with("crc32: "));
            assert!(lines[7].starts_with("sha256: "));
            assert!(lines[8].starts_with("share_b64: "));
            let encoded = B64_STD
                .decode(share["share_b64"].as_str().expect("share_b64"))
                .expect("b64");
            assert_eq!(&encoded[..4], SHAMIR_MAGIC);
            assert_eq!(encoded[4], SHAMIR_VERSION);
            assert_eq!(share["sha256_hex"].as_str().expect("sha").len(), 64);
        }

        let mut combos = Vec::new();
        for a in 0..5 {
            for b in (a + 1)..5 {
                for c in (b + 1)..5 {
                    combos.push([a, b, c]);
                }
            }
        }
        assert_eq!(combos.len(), 10);
        for (combo_idx, combo) in combos.iter().enumerate() {
            let picked = json!([
                shares[combo[0]].clone(),
                shares[combo[1]].clone(),
                shares[combo[2]].clone()
            ]);
            let input = serde_json::to_vec(&picked).expect("input");
            let mut secret_ptr: *mut u8 = std::ptr::null_mut();
            let mut secret_len: usize = 0;
            let rc = av_shamir_recover_json(
                input.as_ptr(),
                input.len(),
                &mut secret_ptr,
                &mut secret_len,
            );
            assert_eq!(rc, AV_FFI_OK, "combo {combo:?}");
            let recovered = slice::from_raw_parts(secret_ptr, secret_len).to_vec();
            free_buffer(secret_ptr, secret_len);
            assert_eq!(recovered, secret, "combo {combo:?}");

            if combo_idx == 0 {
                // 纸卡字符串数组形态
                let cards = json!([
                    shares[combo[0]]["paper_card"].clone(),
                    shares[combo[1]]["paper_card"].clone(),
                    shares[combo[2]]["paper_card"].clone()
                ]);
                let cards_bytes = serde_json::to_vec(&cards).expect("cards");
                let mut ptr2: *mut u8 = std::ptr::null_mut();
                let mut len2: usize = 0;
                assert_eq!(
                    av_shamir_recover_json(cards_bytes.as_ptr(), cards_bytes.len(), &mut ptr2, &mut len2),
                    AV_FFI_OK
                );
                assert_eq!(slice::from_raw_parts(ptr2, len2), &secret[..]);
                free_buffer(ptr2, len2);

                // 桌面 ShamirRecoverRequest {"shares_b64":[...]} 形态
                let shares_b64 = json!({
                    "shares_b64": [
                        shares[combo[0]]["share_b64"].clone(),
                        shares[combo[1]]["share_b64"].clone(),
                        shares[combo[2]]["share_b64"].clone()
                    ]
                });
                let b64_bytes = serde_json::to_vec(&shares_b64).expect("b64");
                let mut ptr3: *mut u8 = std::ptr::null_mut();
                let mut len3: usize = 0;
                assert_eq!(
                    av_shamir_recover_json(b64_bytes.as_ptr(), b64_bytes.len(), &mut ptr3, &mut len3),
                    AV_FFI_OK
                );
                assert_eq!(slice::from_raw_parts(ptr3, len3), &secret[..]);
                free_buffer(ptr3, len3);
            }
        }

        // 2 份拒止
        let two = serde_json::to_vec(&json!([shares[0].clone(), shares[1].clone()])).expect("two");
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        assert_eq!(
            av_shamir_recover_json(two.as_ptr(), two.len(), &mut ptr, &mut len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert!(ptr.is_null() && len == 0);

        // 篡改 1 字节（编码态载荷）被校验和拦截
        let mut encoded = B64_STD
            .decode(shares[0]["share_b64"].as_str().expect("b64"))
            .expect("decode");
        let tamper_idx = encoded.len() - 36 - 1;
        encoded[tamper_idx] ^= 0x01;
        let tampered = json!([
            {
                "version": 1,
                "threshold": 3,
                "total_shares": 5,
                "share_index": 1,
                "vault_id_prefix": TEST_PREFIX,
                "share_b64": B64_STD.encode(&encoded),
                "sha256_hex": shares[0]["sha256_hex"].clone()
            },
            shares[1].clone(),
            shares[2].clone()
        ]);
        let tampered_bytes = serde_json::to_vec(&tampered).expect("tampered");
        assert_eq!(
            av_shamir_recover_json(
                tampered_bytes.as_ptr(),
                tampered_bytes.len(),
                &mut ptr,
                &mut len
            ),
            AV_FFI_ERR_AUTH_OR_DECRYPT
        );

        // 纸卡可读字段篡改（threshold: 3 -> 4）同样拦截
        let bad_card = shares[0]["paper_card"]
            .as_str()
            .expect("card")
            .replace("threshold: 3", "threshold: 4");
        let bad_cards = serde_json::to_vec(&json!([
            bad_card,
            shares[1]["paper_card"].clone(),
            shares[2]["paper_card"].clone()
        ]))
        .expect("bad cards");
        assert_eq!(
            av_shamir_recover_json(bad_cards.as_ptr(), bad_cards.len(), &mut ptr, &mut len),
            AV_FFI_ERR_AUTH_OR_DECRYPT
        );
    }
}

fn desktop_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn desktop_build_share(
    secret: &[u8],
    threshold: u8,
    total: u8,
    index: u8,
    prefix: &str,
    coeffs: &[u8],
) -> (Vec<u8>, String) {
    let coeffs_per_byte = usize::from(threshold - 1);
    let mut payload = vec![0u8; secret.len()];
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        let mut acc = secret_byte;
        let mut x_power = index;
        for k in 0..coeffs_per_byte {
            acc ^= gf_mul(coeffs[byte_idx * coeffs_per_byte + k], x_power);
            x_power = gf_mul(x_power, index);
        }
        payload[byte_idx] = acc;
    }
    let mut header = Vec::new();
    header.extend_from_slice(SHAMIR_MAGIC);
    header.extend_from_slice(&[anchor_mobile_ffi::shamir::SHAMIR_VERSION_V1, threshold, total, index, prefix.len() as u8]);
    header.extend_from_slice(prefix.as_bytes());
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut signed = header.clone();
    signed.extend_from_slice(&payload);
    let crc = desktop_crc32(&signed);
    let sha: [u8; 32] = Sha256::digest(&signed).into();
    let mut encoded = signed;
    encoded.extend_from_slice(&crc.to_be_bytes());
    encoded.extend_from_slice(&sha);
    let sha_hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
    let card = format!(
        "{PAPER_CARD_HEADER}\nversion: {}\nthreshold: {threshold}\ntotal: {total}\nindex: {index}\nvault_prefix: {prefix}\ncrc32: {crc:08x}\nsha256: {sha_hex}\nshare_b64: {}\n",
        anchor_mobile_ffi::shamir::SHAMIR_VERSION_V1,
        B64_STD.encode(&encoded)
    );
    (encoded, card)
}

#[test]
fn ffi_shamir_desktop_format_interop_both_directions() {
    let secret = fixture_secret();
    let threshold = 3u8;
    let total = 5u8;
    let coeffs: Vec<u8> = (0..secret.len() * usize::from(threshold - 1))
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
        .collect();
    let mut cards = Vec::new();
    for index in 1..=total {
        let (encoded, card) = desktop_build_share(
            &secret, threshold, total, index, TEST_PREFIX, &coeffs,
        );
        let decoded = decode_share(&encoded).expect("desktop binary decodable");
        assert_eq!(decoded.index, index);
        assert_eq!(decoded.threshold, threshold);
        assert_eq!(decoded.total, total);
        assert_eq!(decoded.vault_id_prefix, TEST_PREFIX);
        cards.push(card);
    }

    unsafe {
        let input = serde_json::to_vec(&json!([cards[0], cards[2], cards[4]])).expect("cards");
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        assert_eq!(
            av_shamir_recover_json(input.as_ptr(), input.len(), &mut ptr, &mut len),
            AV_FFI_OK
        );
        assert_eq!(slice::from_raw_parts(ptr, len), &secret[..]);
        free_buffer(ptr, len);
    }

    // 反向：移动端签发纸卡 -> 桌面格式解析器（字段映射 + decode_share）100% 无损
    let shares = split_secret(&secret, threshold, total, TEST_PREFIX).expect("split");
    for share in &shares {
        let card = anchor_mobile_ffi::shamir::share_to_paper_card(share).expect("card");
        let fields: std::collections::BTreeMap<&str, &str> = card
            .lines()
            .filter(|line| !line.trim().is_empty() && *line != PAPER_CARD_HEADER)
            .map(|line| line.split_once(':').expect("kv"))
            .map(|(k, v)| (k.trim(), v.trim()))
            .collect();
        assert_eq!(fields.get("version"), Some(&"2"));
        assert_eq!(fields.get("index").map(|v| v.parse::<u8>().unwrap()), Some(share.index));
        assert_eq!(fields.get("vault_prefix"), Some(&TEST_PREFIX));
        let encoded = B64_STD.decode(fields["share_b64"]).expect("b64");
        let parsed = decode_share(&encoded).expect("decode");
        assert_eq!(&parsed, share);
        assert_eq!(parse_paper_card(&card).expect("parse"), *share);
    }
    let recovered = combine_shares(&shares[..3]).expect("combine");
    assert_eq!(&recovered[..], &secret[..]);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(gf_mul(0x57, 0x83), 0xc1);
    let encoded = encode_share(&shares[0]).expect("encode");
    assert_eq!(
        encoded.len(),
        9 + TEST_PREFIX.len()
            + 4
            + anchor_mobile_ffi::shamir::SHAMIR_SLIP39_HMAC_TAG_LEN
            + secret.len()
            + 36
    );
}

#[test]
fn ffi_shamir_rejects_invalid_params_and_bounds() {
    let secret = fixture_secret();
    unsafe {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let split = |s: &[u8], m: u8, n: u8, prefix: &str, out_p: *mut *mut u8, out_l: *mut usize| {
            av_shamir_split_json(
                s.as_ptr(),
                s.len(),
                m,
                n,
                prefix.as_ptr(),
                prefix.len(),
                out_p,
                out_l,
            )
        };
        assert_eq!(
            split(&secret, 1, 3, TEST_PREFIX, &mut ptr, &mut len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            split(&secret, 4, 3, TEST_PREFIX, &mut ptr, &mut len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            split(&secret, 2, 17, TEST_PREFIX, &mut ptr, &mut len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            split(&secret, 2, 3, "bad prefix", &mut ptr, &mut len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        let long_prefix = "a".repeat(65);
        assert_eq!(
            split(&secret, 2, 3, &long_prefix, &mut ptr, &mut len),
            AV_FFI_ERR_SIZE_LIMIT
        );
        assert_eq!(
            av_shamir_split_json(
                std::ptr::null(),
                0,
                2,
                3,
                TEST_PREFIX.as_ptr(),
                TEST_PREFIX.len(),
                &mut ptr,
                &mut len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        let too_big = vec![0x41u8; 4097];
        assert_eq!(
            split(&too_big, 2, 3, TEST_PREFIX, &mut ptr, &mut len),
            AV_FFI_ERR_SIZE_LIMIT
        );
        assert_eq!(
            av_shamir_split_json(
                secret.as_ptr(),
                secret.len(),
                2,
                3,
                TEST_PREFIX.as_ptr(),
                TEST_PREFIX.len(),
                std::ptr::null_mut(),
                &mut len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );

        let malformed = b"not-json";
        assert_eq!(
            av_shamir_recover_json(malformed.as_ptr(), malformed.len(), &mut ptr, &mut len),
            AV_FFI_ERR_FORMAT
        );
        let oversized = vec![b' '; 1024 * 1024 + 1];
        assert_eq!(
            av_shamir_recover_json(oversized.as_ptr(), oversized.len(), &mut ptr, &mut len),
            AV_FFI_ERR_SIZE_LIMIT
        );
        assert_eq!(
            av_shamir_recover_json(
                std::ptr::null(),
                0,
                &mut ptr,
                &mut len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_shamir_recover_json(
                b"[]".as_ptr(),
                2,
                std::ptr::null_mut(),
                &mut len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
    }
}

#[test]
fn ffi_sd_jwt_matched_missing_tampered_and_bad_alg() {
    let d1 = disclosure_segment("salt-1", "given_name", &json!("Ada"));
    let d2 = disclosure_segment("salt-2", "family_name", &json!("Lovelace"));
    let d3 = disclosure_segment("salt-3", "email", &json!("ada@example.invalid"));
    let disclosures = vec![d1.clone(), d2.clone(), d3.clone()];

    unsafe {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;

        // 1) 正常 3 声明全匹配 + key binding
        let token = make_sd_jwt(&disclosures, "sha-256", true);
        let rc = av_privacy_decode_sd_jwt_json(
            token.as_ptr(),
            token.len(),
            &mut ptr,
            &mut len,
        );
        assert_eq!(rc, AV_FFI_OK);
        let decoded = take_json_buffer(ptr, len);
        assert_eq!(decoded["signature_checked"], false);
        assert_eq!(decoded["sd_alg"], "sha-256");
        assert_eq!(decoded["matched_disclosure_count"], 3);
        assert_eq!(decoded["unmatched_disclosure_count"], 0);
        assert_eq!(decoded["all_disclosures_matched"], true);
        assert_eq!(decoded["all_digests_matched"], true);
        assert_eq!(decoded["key_binding_present"], true);
        assert_eq!(decoded["key_binding_payload"]["nonce"], "n1");
        assert_eq!(decoded["disclosures"][0]["claim_name"], "given_name");
        assert_eq!(decoded["disclosures"][2]["claim_value"], "ada@example.invalid");
        assert_eq!(decoded["expected_digests"].as_array().unwrap().len(), 3);

        // 2) 缺失 1 条声明
        let expected_digests = vec![d1.1.clone(), d2.1.clone(), d3.1.clone()];
        let missing =
            make_sd_jwt_with_digests(&disclosures[..2], &expected_digests, "sha-256", false);
        let rc = av_privacy_decode_sd_jwt_json(
            missing.as_ptr(),
            missing.len(),
            &mut ptr,
            &mut len,
        );
        assert_eq!(rc, AV_FFI_OK);
        let decoded = take_json_buffer(ptr, len);
        assert_eq!(decoded["matched_disclosure_count"], 2);
        assert_eq!(decoded["unmatched_disclosure_count"], 0);
        assert_eq!(decoded["all_disclosures_matched"], true);
        assert_eq!(decoded["all_digests_matched"], false);
        assert_eq!(decoded["unmatched_digests"].as_array().unwrap().len(), 1);
        assert_eq!(decoded["unmatched_digests"][0], d3.1);

        // 3) 篡改声明值
        let tampered_d3 = disclosure_segment("salt-3", "email", &json!("tampered@example.invalid"));
        let tampered = make_sd_jwt_with_digests(
            &[d1, d2, tampered_d3],
            &expected_digests,
            "sha-256",
            false,
        );
        let rc = av_privacy_decode_sd_jwt_json(
            tampered.as_ptr(),
            tampered.len(),
            &mut ptr,
            &mut len,
        );
        assert_eq!(rc, AV_FFI_OK);
        let decoded = take_json_buffer(ptr, len);
        assert_eq!(decoded["matched_disclosure_count"], 2);
        assert_eq!(decoded["unmatched_disclosure_count"], 1);
        assert_eq!(decoded["all_disclosures_matched"], false);
        assert_eq!(decoded["all_digests_matched"], false);
        assert_eq!(decoded["disclosures"][2]["matched"], false);
        assert_eq!(decoded["unmatched_digests"][0], d3.1);

        // 4) 非法算法拒止
        let bad_alg = make_sd_jwt(&disclosures, "sha-512", false);
        let rc = av_privacy_decode_sd_jwt_json(
            bad_alg.as_ptr(),
            bad_alg.len(),
            &mut ptr,
            &mut len,
        );
        assert_eq!(rc, AV_FFI_ERR_FORMAT);
        assert!(ptr.is_null() && len == 0);

        // 5) 畸形输入
        let spaces = b"   ";
        assert_eq!(
            av_privacy_decode_sd_jwt_json(spaces.as_ptr(), spaces.len(), &mut ptr, &mut len),
            AV_FFI_ERR_FORMAT
        );
        let bad_b64 = b"@@@.@@@.sig";
        assert_eq!(
            av_privacy_decode_sd_jwt_json(bad_b64.as_ptr(), bad_b64.len(), &mut ptr, &mut len),
            AV_FFI_ERR_FORMAT
        );
        let oversized = vec![b'a'; 256 * 1024 + 1];
        assert_eq!(
            av_privacy_decode_sd_jwt_json(
                oversized.as_ptr(),
                oversized.len(),
                &mut ptr,
                &mut len
            ),
            AV_FFI_ERR_SIZE_LIMIT
        );
    }
}

#[test]
fn ffi_v2_null_pointer_out_of_bounds_and_free_safety() {
    let secret = fixture_secret();
    unsafe {
        av_mobile_free_buffer(std::ptr::null_mut(), 0);

        // derive_index_key：空指针 / 错误长度 / 输出清零
        assert_eq!(
            av_autofill_derive_index_key(std::ptr::null(), 32, [0u8; 32].as_mut_ptr(), 32),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        let mut out_key = [0xAAu8; 32];
        assert_eq!(
            av_autofill_derive_index_key(secret.as_ptr(), 31, out_key.as_mut_ptr(), 32),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_autofill_derive_index_key(secret.as_ptr(), 33, out_key.as_mut_ptr(), 32),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_autofill_derive_index_key(secret.as_ptr(), 32, std::ptr::null_mut(), 32),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_autofill_derive_index_key(secret.as_ptr(), 32, out_key.as_mut_ptr(), 31),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_autofill_derive_index_key(std::ptr::null(), 32, out_key.as_mut_ptr(), 32),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(out_key, [0u8; 32]);

        // shamir_split_json 空指针
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        assert_eq!(
            av_shamir_split_json(
                std::ptr::null(),
                0,
                2,
                3,
                TEST_PREFIX.as_ptr(),
                TEST_PREFIX.len(),
                &mut out_ptr,
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_shamir_split_json(
                secret.as_ptr(),
                secret.len(),
                2,
                3,
                std::ptr::null(),
                0,
                &mut out_ptr,
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_shamir_split_json(
                secret.as_ptr(),
                secret.len(),
                2,
                3,
                TEST_PREFIX.as_ptr(),
                TEST_PREFIX.len(),
                std::ptr::null_mut(),
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );

        // shamir_recover_json 空指针
        let bad_json = b"[]";
        assert_eq!(
            av_shamir_recover_json(
                std::ptr::null(),
                0,
                &mut out_ptr,
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_shamir_recover_json(
                bad_json.as_ptr(),
                bad_json.len(),
                std::ptr::null_mut(),
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );

        // sd_jwt 空指针 / 非法 UTF-8
        let bad_utf8 = [0xFFu8, 0xFE, 0xFD];
        assert_eq!(
            av_privacy_decode_sd_jwt_json(std::ptr::null(), 0, &mut out_ptr, &mut out_len),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_privacy_decode_sd_jwt_json(
                bad_utf8.as_ptr(),
                bad_utf8.len(),
                &mut out_ptr,
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            av_privacy_decode_sd_jwt_json(
                b"x".as_ptr(),
                1,
                std::ptr::null_mut(),
                &mut out_len
            ),
            AV_FFI_ERR_INVALID_ARGUMENT
        );
    }
}

#[test]
fn db26_shamir_slip39_hmac_and_rfc9901_sd_jwt_strict_guards() {
    // 1. DB-26 SLIP-0039 4B HMAC：混合两套不同秘密但同元数据的合法 v2 分片必拒
    let secret_a = fixture_secret();
    let mut secret_b = fixture_secret();
    secret_b[0] ^= 0x01;
    let shares_a = split_secret(&secret_a, 2, 3, TEST_PREFIX).expect("split a");
    let shares_b = split_secret(&secret_b, 2, 3, TEST_PREFIX).expect("split b");
    assert_eq!(shares_a[0].version, SHAMIR_VERSION);
    let err = anchor_mobile_ffi::shamir::combine_shares(&[shares_a[0].clone(), shares_b[1].clone()])
        .unwrap_err();
    assert!(
        err.to_string().contains("SHAMIR_SHARE_INTEGRITY_FAILED"),
        "unexpected err: {err}"
    );

    // 2. RFC 9901 SD-JWT：dc+sd-jwt 放行，alg=none / 非法 typ / 重复 _sd 硬拒
    let (disc, digest) = disclosure_segment("salt-ffi-9901", "given_name", &json!("Alice"));
    let h_ok = b64u(br#"{"alg":"ES256","typ":"dc+sd-jwt"}"#);
    let p_ok = b64u(serde_json::to_string(&json!({"_sd_alg":"sha-256","_sd":[digest]})).unwrap().as_bytes());
    let decoded = anchor_mobile_ffi::sd_jwt::decode_sd_jwt_readonly(&format!("{h_ok}.{p_ok}.sig~{disc}~"))
        .expect("dc+sd-jwt valid");
    assert!(decoded.all_disclosures_matched);

    let h_none = b64u(br#"{"alg":"none","typ":"dc+sd-jwt"}"#);
    assert!(anchor_mobile_ffi::sd_jwt::decode_sd_jwt_readonly(&format!("{h_none}.{p_ok}.sig~{disc}~")).is_err());

    let h_bad_typ = b64u(br#"{"alg":"ES256","typ":"jwt"}"#);
    assert!(anchor_mobile_ffi::sd_jwt::decode_sd_jwt_readonly(&format!("{h_bad_typ}.{p_ok}.sig~{disc}~")).is_err());

    let p_dup = b64u(serde_json::to_string(&json!({"_sd_alg":"sha-256","_sd":[digest, digest]})).unwrap().as_bytes());
    assert!(anchor_mobile_ffi::sd_jwt::decode_sd_jwt_readonly(&format!("{h_ok}.{p_dup}.sig~{disc}~")).is_err());
}
