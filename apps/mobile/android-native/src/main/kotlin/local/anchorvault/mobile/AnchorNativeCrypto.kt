package local.anchorvault.mobile

import java.util.Arrays

/**
 * Kotlin binding for `libanchor_mobile_ffi.so` (C-ABI v2, 9 exported symbols).
 *
 * Public wrappers copy sensitive inputs into working arrays and wipe them with
 * `Arrays.fill(..., 0)` inside `finally`; callers remain responsible for wiping
 * values returned to them. No sensitive data is cached in this object.
 *
 * Native symbols resolved here (`jni/anchor_mobile_jni.c`):
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeFfiVersion`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeriveAutofillIndexKey`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeriveAutofillIndexKeySalted`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeQueryDomainJson`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeDeltaVerifyEnvelope`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeShamirSplitJson`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeShamirRecoverJson`
 *  - `Java_local_anchorvault_mobile_AnchorNativeCrypto_nativePrivacyDecodeSdJwtJson`
 */
object AnchorNativeCrypto {
    init {
        System.loadLibrary("anchor_mobile_ffi")
    }

    external fun nativeFfiVersion(): Int

    external fun nativeDeriveAutofillIndexKey(dek: ByteArray): ByteArray

    external fun nativeDeriveAutofillIndexKeySalted(dek: ByteArray, salt: ByteArray?): ByteArray

    external fun nativeQueryDomainJson(
        blob: ByteArray,
        vaultId: ByteArray,
        key: ByteArray,
        queryDomain: ByteArray,
    ): String

    external fun nativeDeltaVerifyEnvelope(
        envelope: ByteArray,
        vaultId: ByteArray,
        deviceId: ByteArray,
        expectedSeq: Long,
        pubkeyB64: ByteArray,
    ): Int

    external fun nativeShamirSplitJson(
        secret: ByteArray,
        thresholdM: Int,
        totalSharesN: Int,
        vaultIdPrefix: ByteArray,
    ): String

    external fun nativeShamirRecoverJson(sharesJson: ByteArray): ByteArray

    external fun nativePrivacyDecodeSdJwtJson(sdJwt: ByteArray): String

    fun ffiVersion(): Int = nativeFfiVersion()

    /** Salt-less C-ABI v2 derivation: `HKDF-SHA256(DEK, info = "av.v1.autofill")`. */
    fun deriveAutofillIndexKey(dek: ByteArray): ByteArray {
        val work = dek.copyOf()
        return try {
            require(work.size == 32) { "DEK must be 32 bytes" }
            nativeDeriveAutofillIndexKey(work)
        } finally {
            Arrays.fill(work, 0.toByte())
        }
    }

    /**
     * Desktop-parity derivation using the vault's 16-byte `hkdf_salt`:
     * `HKDF-SHA256(ikm = DEK, salt = hkdf_salt, info = "av.v1.autofill", len = 32)`.
     * `salt == null` or an empty salt degrades to the salt-less variant.
     */
    fun deriveAutofillIndexKeySalted(dek: ByteArray, hkdfSalt: ByteArray?): ByteArray {
        val workDek = dek.copyOf()
        val workSalt = hkdfSalt?.copyOf()
        return try {
            require(workDek.size == 32) { "DEK must be 32 bytes" }
            require(workSalt == null || workSalt.size <= 128) {
                "hkdf_salt must be at most 128 bytes"
            }
            nativeDeriveAutofillIndexKeySalted(workDek, workSalt)
        } finally {
            Arrays.fill(workDek, 0.toByte())
            if (workSalt != null) {
                Arrays.fill(workSalt, 0.toByte())
            }
        }
    }

    /** Decrypts `autofill_index.enc` without Argon2id and returns matching entries JSON. */
    fun queryDomainJson(
        blob: ByteArray,
        vaultId: String,
        key: ByteArray,
        queryDomain: String,
    ): String {
        val vaultBytes = vaultId.toByteArray(Charsets.UTF_8)
        val domainBytes = queryDomain.toByteArray(Charsets.UTF_8)
        val workKey = key.copyOf()
        return try {
            require(workKey.size == 32) { "autofill_index_key must be 32 bytes" }
            nativeQueryDomainJson(blob, vaultBytes, workKey, domainBytes)
        } finally {
            Arrays.fill(vaultBytes, 0.toByte())
            Arrays.fill(domainBytes, 0.toByte())
            Arrays.fill(workKey, 0.toByte())
        }
    }

    /** Verifies a `.avdelta` envelope signature and metadata; returns an `AV_FFI_*` code. */
    fun deltaVerifyEnvelope(
        envelope: String,
        vaultId: String,
        deviceId: String,
        expectedSeq: Long,
        pubkeyB64: String,
    ): Int {
        val envelopeBytes = envelope.toByteArray(Charsets.UTF_8)
        val vaultBytes = vaultId.toByteArray(Charsets.UTF_8)
        val deviceBytes = deviceId.toByteArray(Charsets.UTF_8)
        val pubkeyBytes = pubkeyB64.toByteArray(Charsets.UTF_8)
        return try {
            nativeDeltaVerifyEnvelope(
                envelopeBytes,
                vaultBytes,
                deviceBytes,
                expectedSeq,
                pubkeyBytes,
            )
        } finally {
            Arrays.fill(envelopeBytes, 0.toByte())
            Arrays.fill(vaultBytes, 0.toByte())
            Arrays.fill(deviceBytes, 0.toByte())
            Arrays.fill(pubkeyBytes, 0.toByte())
        }
    }

    /** Splits `secret` into M-of-N Shamir shares JSON aligned with desktop `ShamirShareDto`. */
    fun shamirSplitJson(
        secret: ByteArray,
        thresholdM: Int,
        totalSharesN: Int,
        vaultIdPrefix: String,
    ): String {
        val workSecret = secret.copyOf()
        val prefixBytes = vaultIdPrefix.toByteArray(Charsets.UTF_8)
        return try {
            nativeShamirSplitJson(workSecret, thresholdM, totalSharesN, prefixBytes)
        } finally {
            Arrays.fill(workSecret, 0.toByte())
            Arrays.fill(prefixBytes, 0.toByte())
        }
    }

    /** Recovers the raw secret bytes from Shamir shares JSON; callers must wipe the result. */
    fun shamirRecoverJson(sharesJson: String): ByteArray {
        val sharesBytes = sharesJson.toByteArray(Charsets.UTF_8)
        return try {
            nativeShamirRecoverJson(sharesBytes)
        } finally {
            Arrays.fill(sharesBytes, 0.toByte())
        }
    }

    /** Read-only SD-JWT disclosure decode; never performs network I/O or signature checks. */
    fun privacyDecodeSdJwtJson(sdJwt: String): String {
        val sdJwtBytes = sdJwt.toByteArray(Charsets.UTF_8)
        return try {
            nativePrivacyDecodeSdJwtJson(sdJwtBytes)
        } finally {
            Arrays.fill(sdJwtBytes, 0.toByte())
        }
    }
}
