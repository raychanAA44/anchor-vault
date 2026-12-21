/* Anchor Vault Wave R7 · Android 16 (API 36) JNI glue for anchor-mobile-ffi C-ABI v2.
 *
 * Security invariants: zero Tauri, zero SQLite, zero Argon2id, zero network I/O;
 * JNI byte[] copies are zeroized through a volatile pointer before free(), every
 * Rust-owned output buffer is released via av_mobile_free_buffer(), and no static
 * mutable sensitive state is kept.
 */

#include <jni.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "anchor_mobile_ffi.h"

static void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0) {
        *p = 0;
        p++;
        len--;
    }
}

static void wipe_free(uint8_t *buf, size_t len) {
    if (buf != NULL) {
        secure_zero(buf, len);
        free(buf);
    }
}

static void throw_java_exception(JNIEnv *env, const char *class_name, const char *message) {
    if (env == NULL || (*env)->ExceptionCheck(env)) {
        return;
    }
    jclass cls = (*env)->FindClass(env, class_name);
    if (cls == NULL) {
        return;
    }
    (*env)->ThrowNew(env, cls, message);
    (*env)->DeleteLocalRef(env, cls);
}

static void throw_for_ffi_rc(JNIEnv *env, int32_t rc) {
    const char *message;
    switch (rc) {
        case AV_FFI_ERR_INVALID_ARGUMENT: message = "anchor-mobile-ffi invalid argument"; break;
        case AV_FFI_ERR_SIZE_LIMIT: message = "anchor-mobile-ffi size limit exceeded"; break;
        case AV_FFI_ERR_AUTH_OR_DECRYPT: message = "anchor-mobile-ffi auth/decrypt failed"; break;
        case AV_FFI_ERR_FORMAT: message = "anchor-mobile-ffi malformed input"; break;
        default: message = "anchor-mobile-ffi internal failure"; break;
    }
    throw_java_exception(env, "java/lang/IllegalStateException", message);
}

/* NULL array yields (NULL, 0) so the Rust FFI layer remains the argument validator. */
static int copy_array_in(JNIEnv *env, jbyteArray array, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    if (array == NULL) {
        return 1;
    }
    jsize raw_len = (*env)->GetArrayLength(env, array);
    if ((*env)->ExceptionCheck(env) || raw_len < 0) {
        return 0;
    }
    size_t len = (size_t)raw_len;
    uint8_t *buf = (uint8_t *)malloc(len > 0 ? len : 1u);
    if (buf == NULL) {
        throw_java_exception(env, "java/lang/OutOfMemoryError", "anchor-mobile-ffi JNI malloc failed");
        return 0;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, array, 0, raw_len, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            wipe_free(buf, len);
            return 0;
        }
    }
    *out_buf = buf;
    *out_len = len;
    return 1;
}

static jbyteArray new_jbyte_array_from_rust(JNIEnv *env, uint8_t *buf, size_t len, int32_t rc) {
    if (rc != AV_FFI_OK) {
        if (buf != NULL) {
            av_mobile_free_buffer(buf, len);
        }
        throw_for_ffi_rc(env, rc);
        return NULL;
    }
    if (buf == NULL || len > (size_t)INT_MAX) {
        if (buf != NULL) {
            av_mobile_free_buffer(buf, len);
        }
        throw_java_exception(env, "java/lang/IllegalStateException", "anchor-mobile-ffi unusable buffer");
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)len);
    if (result != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)len, (const jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->DeleteLocalRef(env, result);
            result = NULL;
        }
    }
    av_mobile_free_buffer(buf, len);
    return result;
}

static jstring new_jstring_from_rust(JNIEnv *env, uint8_t *buf, size_t len, int32_t rc) {
    if (rc != AV_FFI_OK) {
        if (buf != NULL) {
            av_mobile_free_buffer(buf, len);
        }
        throw_for_ffi_rc(env, rc);
        return NULL;
    }
    if (buf == NULL || len > (size_t)INT_MAX - 1u) {
        if (buf != NULL) {
            av_mobile_free_buffer(buf, len);
        }
        throw_java_exception(env, "java/lang/IllegalStateException", "anchor-mobile-ffi unusable JSON");
        return NULL;
    }
    size_t copy_len = len + 1u;
    char *copy = (char *)malloc(copy_len);
    if (copy == NULL) {
        av_mobile_free_buffer(buf, len);
        throw_java_exception(env, "java/lang/OutOfMemoryError", "anchor-mobile-ffi JNI JSON malloc failed");
        return NULL;
    }
    memcpy(copy, buf, len);
    copy[len] = '\0';
    av_mobile_free_buffer(buf, len);
    jstring result = (*env)->NewStringUTF(env, copy);
    secure_zero(copy, copy_len);
    free(copy);
    return result;
}

static jbyteArray out_key_to_jbytearray(JNIEnv *env, const uint8_t *key, size_t len, int32_t rc) {
    jbyteArray result = NULL;
    if (rc == AV_FFI_OK) {
        result = (*env)->NewByteArray(env, (jsize)len);
        if (result != NULL) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)len, (const jbyte *)key);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->DeleteLocalRef(env, result);
                result = NULL;
            }
        }
    } else {
        throw_for_ffi_rc(env, rc);
    }
    return result;
}

JNIEXPORT jint JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeFfiVersion(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return (jint)av_mobile_ffi_version();
}

JNIEXPORT jbyteArray JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeriveAutofillIndexKey(
    JNIEnv *env, jobject thiz, jbyteArray dek) {
    (void)thiz;
    uint8_t *dek_buf = NULL;
    size_t dek_len = 0;
    uint8_t out_key[32] = {0};
    if (!copy_array_in(env, dek, &dek_buf, &dek_len)) {
        return NULL;
    }
    int32_t rc = av_autofill_derive_index_key(dek_buf, dek_len, out_key, sizeof(out_key));
    wipe_free(dek_buf, dek_len);
    jbyteArray result = out_key_to_jbytearray(env, out_key, sizeof(out_key), rc);
    secure_zero(out_key, sizeof(out_key));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeriveAutofillIndexKeySalted(
    JNIEnv *env, jobject thiz, jbyteArray dek, jbyteArray salt) {
    (void)thiz;
    uint8_t *dek_buf = NULL;
    uint8_t *salt_buf = NULL;
    size_t dek_len = 0;
    size_t salt_len = 0;
    uint8_t out_key[32] = {0};
    if (!copy_array_in(env, dek, &dek_buf, &dek_len)) {
        return NULL;
    }
    if (!copy_array_in(env, salt, &salt_buf, &salt_len)) {
        wipe_free(dek_buf, dek_len);
        return NULL;
    }
    int32_t rc = av_autofill_derive_index_key_salted(
        dek_buf, dek_len, salt_buf, salt_len, out_key, sizeof(out_key));
    wipe_free(dek_buf, dek_len);
    wipe_free(salt_buf, salt_len);
    jbyteArray result = out_key_to_jbytearray(env, out_key, sizeof(out_key), rc);
    secure_zero(out_key, sizeof(out_key));
    return result;
}

JNIEXPORT jstring JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeQueryDomainJson(
    JNIEnv *env, jobject thiz, jbyteArray blob, jbyteArray vault_id,
    jbyteArray key, jbyteArray query_domain) {
    (void)thiz;
    uint8_t *blob_buf = NULL, *vault_buf = NULL, *key_buf = NULL, *domain_buf = NULL;
    size_t blob_len = 0, vault_len = 0, key_len = 0, domain_len = 0;
    uint8_t *out_json = NULL;
    size_t out_len = 0;
    if (!copy_array_in(env, blob, &blob_buf, &blob_len) ||
        !copy_array_in(env, vault_id, &vault_buf, &vault_len) ||
        !copy_array_in(env, key, &key_buf, &key_len) ||
        !copy_array_in(env, query_domain, &domain_buf, &domain_len)) {
        wipe_free(blob_buf, blob_len);
        wipe_free(vault_buf, vault_len);
        wipe_free(key_buf, key_len);
        wipe_free(domain_buf, domain_len);
        return NULL;
    }
    int32_t rc = av_autofill_query_domain_json(
        blob_buf, blob_len, vault_buf, vault_len, key_buf, key_len,
        domain_buf, domain_len, &out_json, &out_len);
    wipe_free(blob_buf, blob_len);
    wipe_free(vault_buf, vault_len);
    wipe_free(key_buf, key_len);
    wipe_free(domain_buf, domain_len);
    return new_jstring_from_rust(env, out_json, out_len, rc);
}

JNIEXPORT jint JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeltaVerifyEnvelope(
    JNIEnv *env, jobject thiz, jbyteArray envelope, jbyteArray vault_id,
    jbyteArray device_id, jlong expected_seq, jbyteArray pubkey_b64) {
    (void)thiz;
    uint8_t *envelope_buf = NULL, *vault_buf = NULL, *device_buf = NULL, *pubkey_buf = NULL;
    size_t envelope_len = 0, vault_len = 0, device_len = 0, pubkey_len = 0;
    int32_t rc = AV_FFI_ERR_INTERNAL_PANIC;
    if (copy_array_in(env, envelope, &envelope_buf, &envelope_len) &&
        copy_array_in(env, vault_id, &vault_buf, &vault_len) &&
        copy_array_in(env, device_id, &device_buf, &device_len) &&
        copy_array_in(env, pubkey_b64, &pubkey_buf, &pubkey_len)) {
        rc = av_delta_verify_envelope(
            envelope_buf, envelope_len, vault_buf, vault_len, device_buf, device_len,
            (uint64_t)expected_seq, pubkey_buf, pubkey_len);
    }
    wipe_free(envelope_buf, envelope_len);
    wipe_free(vault_buf, vault_len);
    wipe_free(device_buf, device_len);
    wipe_free(pubkey_buf, pubkey_len);
    return (jint)rc;
}

JNIEXPORT jstring JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeShamirSplitJson(
    JNIEnv *env, jobject thiz, jbyteArray secret, jint threshold_m,
    jint total_shares_n, jbyteArray vault_id_prefix) {
    (void)thiz;
    if (threshold_m < 0 || threshold_m > 255 || total_shares_n < 0 || total_shares_n > 255) {
        throw_java_exception(
            env, "java/lang/IllegalArgumentException", "threshold_m/total_shares_n must fit uint8");
        return NULL;
    }
    uint8_t *secret_buf = NULL, *prefix_buf = NULL;
    size_t secret_len = 0, prefix_len = 0;
    uint8_t *out_json = NULL;
    size_t out_len = 0;
    if (!copy_array_in(env, secret, &secret_buf, &secret_len) ||
        !copy_array_in(env, vault_id_prefix, &prefix_buf, &prefix_len)) {
        wipe_free(secret_buf, secret_len);
        wipe_free(prefix_buf, prefix_len);
        return NULL;
    }
    int32_t rc = av_shamir_split_json(
        secret_buf, secret_len, (uint8_t)threshold_m, (uint8_t)total_shares_n,
        prefix_buf, prefix_len, &out_json, &out_len);
    wipe_free(secret_buf, secret_len);
    wipe_free(prefix_buf, prefix_len);
    return new_jstring_from_rust(env, out_json, out_len, rc);
}

JNIEXPORT jbyteArray JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeShamirRecoverJson(
    JNIEnv *env, jobject thiz, jbyteArray shares_json) {
    (void)thiz;
    uint8_t *shares_buf = NULL;
    size_t shares_len = 0;
    uint8_t *out_secret = NULL;
    size_t out_secret_len = 0;
    if (!copy_array_in(env, shares_json, &shares_buf, &shares_len)) {
        return NULL;
    }
    int32_t rc = av_shamir_recover_json(
        shares_buf, shares_len, &out_secret, &out_secret_len);
    wipe_free(shares_buf, shares_len);
    return new_jbyte_array_from_rust(env, out_secret, out_secret_len, rc);
}

JNIEXPORT jstring JNICALL
Java_local_anchorvault_mobile_AnchorNativeCrypto_nativePrivacyDecodeSdJwtJson(
    JNIEnv *env, jobject thiz, jbyteArray sd_jwt) {
    (void)thiz;
    uint8_t *sd_jwt_buf = NULL;
    size_t sd_jwt_len = 0;
    uint8_t *out_json = NULL;
    size_t out_len = 0;
    if (!copy_array_in(env, sd_jwt, &sd_jwt_buf, &sd_jwt_len)) {
        return NULL;
    }
    int32_t rc = av_privacy_decode_sd_jwt_json(
        sd_jwt_buf, sd_jwt_len, &out_json, &out_len);
    wipe_free(sd_jwt_buf, sd_jwt_len);
    return new_jstring_from_rust(env, out_json, out_len, rc);
}
