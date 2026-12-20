/* Anchor Vault Wave R3-4 · Mobile Shared Core C99 ABI Header
 *
 * Strictly zero Tauri, zero SQLite/SQLCipher, zero Argon2id, zero network I/O.
 * All returned heap buffers MUST be released via av_mobile_free_buffer(),
 * which zeroizes the buffer in place before freeing memory.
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

/* Returns the C-ABI contract version (currently 1). */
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
