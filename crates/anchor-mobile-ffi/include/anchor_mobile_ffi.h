/* Anchor Vault Wave R7 · Mobile Shared Core C99 ABI Header (v2)
 *
 * Strictly zero Tauri, zero SQLite/SQLCipher, zero Argon2id, zero network I/O.
 * All returned heap buffers MUST be released via av_mobile_free_buffer(),
 * which zeroizes the buffer in place before freeing memory.
 *
 * ABI compatibility: all 4 v1 symbols are preserved with identical signatures;
 * v2 is strictly additive: 9 exported symbols total (av_mobile_ffi_version() returns 2),
 * including the salted HKDF variant aligned with desktop `hkdf_salt`.
 */

#ifndef ANCHOR_MOBILE_FFI_H
#define ANCHOR_MOBILE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AV_FFI_OK                   0
#define AV_FFI_ERR_INVALID_ARGUMENT 1
#define AV_FFI_ERR_SIZE_LIMIT       2
#define AV_FFI_ERR_AUTH_OR_DECRYPT  3
#define AV_FFI_ERR_FORMAT           4
#define AV_FFI_ERR_INTERNAL_PANIC   5

/* Returns the C-ABI contract version (currently 2). */
uint32_t av_mobile_ffi_version(void);

/* Decrypts autofill_index.enc with zero Argon2id calls and queries entries matching query_domain.
 * On AV_FFI_OK, writes a newly allocated UTF-8 JSON array buffer to *out_json_ptr / *out_json_len.
 * The caller MUST release the buffer with av_mobile_free_buffer(*out_json_ptr, *out_json_len).
 */
int32_t av_autofill_query_domain_json(
    const uint8_t *blob_ptr,
    size_t blob_len,
    const uint8_t *vault_id_ptr,
    size_t vault_id_len,
    const uint8_t *key_ptr,
    size_t key_len,
    const uint8_t *query_domain_ptr,
    size_t query_domain_len,
    uint8_t **out_json_ptr,
    size_t *out_json_len
);

/* Derives a 32-byte autofill_index key from a 32-byte DEK:
 * HKDF-SHA256(ikm = DEK, salt = none, info = "av.v1.autofill", len = 32).
 * Requires dek_len == 32 and out_key_len == 32; out_key_ptr is zeroized on failure.
 */
int32_t av_autofill_derive_index_key(
    const uint8_t *dek_ptr,
    size_t dek_len,
    uint8_t *out_key_ptr,
    size_t out_key_len
);

/* Derives a 32-byte autofill_index key with the desktop production hkdf_salt:
 * HKDF-SHA256(ikm = 32B DEK, salt = hkdf_salt, info = "av.v1.autofill", len = 32),
 * byte-identical to desktop VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt).
 * Requires ikm_ptr != NULL && ikm_len == 32, out_key_ptr != NULL && out_key_len == 32.
 * When salt_len == 0, salt_ptr may be NULL or non-NULL (degrades to the salt-less variant);
 * when salt_len > 0, salt_ptr must be non-NULL and salt_len <= 128.
 * out_key_ptr[0..32] is zeroized on failure or panic.
 */
int32_t av_autofill_derive_index_key_salted(
    const uint8_t *ikm_ptr,
    size_t ikm_len,
    const uint8_t *salt_ptr,
    size_t salt_len,
    uint8_t *out_key_ptr,
    size_t out_key_len
);

/* Splits secret into threshold_m-of-total_shares_n GF(256) Shamir shares (2 <= M <= N <= 16,
 * 1..=4096 secret bytes, 1..=64 ASCII vault_id_prefix bytes) and writes UTF-8 JSON to
 * *out_json_ptr / *out_json_len (field names align with desktop ShamirShareDto: share_b64,
 * paper_card, sha256_hex, threshold, total_shares, share_index, vault_id_prefix, version).
 * The caller MUST release the buffer with av_mobile_free_buffer().
 */
int32_t av_shamir_split_json(
    const uint8_t *secret_ptr,
    size_t secret_len,
    uint8_t threshold_m,
    uint8_t total_shares_n,
    const uint8_t *vault_id_prefix_ptr,
    size_t vault_id_prefix_len,
    uint8_t **out_json_ptr,
    size_t *out_json_len
);

/* Recovers the raw secret bytes from Shamir shares JSON (array of share objects / paper cards /
 * base64 strings, {"shares":[...]} or desktop {"shares_b64":[...]} shape).
 * On AV_FFI_OK, writes the raw secret buffer to *out_secret_ptr / *out_secret_len.
 * The caller MUST release the buffer with av_mobile_free_buffer() (zeroized in place).
 */
int32_t av_shamir_recover_json(
    const uint8_t *shares_json_ptr,
    size_t shares_json_len,
    uint8_t **out_secret_ptr,
    size_t *out_secret_len
);

/* Read-only SD-JWT disclosure decoder: parses <issuer_jwt>~<disc1>~...~[kb_jwt], verifies
 * SHA-256(disclosure) against "_sd" digests and returns UTF-8 JSON aligned with desktop
 * PrivacyDecodeSdJwtResponse. Never performs network I/O and never verifies signatures
 * (signature_checked is always false); only "_sd_alg" = "sha-256" is accepted.
 * The caller MUST release the buffer with av_mobile_free_buffer().
 */
int32_t av_privacy_decode_sd_jwt_json(
    const uint8_t *sd_jwt_ptr,
    size_t sd_jwt_len,
    uint8_t **out_json_ptr,
    size_t *out_json_len
);

/* Verifies a .avdelta JSON envelope (format, vault_id, device_id, seq_no, delta_hash, Ed25519 signature)
 * without decrypting the payload.
 */
int32_t av_delta_verify_envelope(
    const uint8_t *envelope_ptr,
    size_t envelope_len,
    const uint8_t *vault_id_ptr,
    size_t vault_id_len,
    const uint8_t *device_id_ptr,
    size_t device_id_len,
    uint64_t expected_seq,
    const uint8_t *pubkey_b64_ptr,
    size_t pubkey_b64_len
);

/* Zeroizes [ptr..ptr+len] in place and frees a buffer allocated by this library.
 * Safe no-op if ptr == NULL or len == 0.
 */
void av_mobile_free_buffer(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ANCHOR_MOBILE_FFI_H */
