package local.anchorvault.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AndroidKeyStore-backed sealing of the 32-byte `autofill_index_key` and the
 * `autofill_index.enc` blob inside `context.noBackupFilesDir` (never auto-backed up).
 *
 * AES-256-GCM key prefers `setIsStrongBoxBacked(true)`; when the device throws
 * `StrongBoxUnavailableException` it honestly downgrades to a TEE-backed KeyStore
 * key and records the active backend identifier (`strongbox` | `tee_fallback`).
 */
class AnchorStrongBoxKeystore(context: Context) {
    companion object {
        const val BACKEND_STRONGBOX = "strongbox"
        const val BACKEND_TEE_FALLBACK = "tee_fallback"
        const val AUTOFILL_INDEX_KEY_BYTES = 32
        const val MAX_AUTOFILL_INDEX_BYTES = 10 * 1024 * 1024

        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "anchor_vault_autofill_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_BYTES = 16
        private const val HEADER_BYTES = 6
        private const val MIN_SEALED_BYTES = HEADER_BYTES + GCM_IV_BYTES + GCM_TAG_BYTES
        private const val MAX_SEALED_KEY_BYTES =
            HEADER_BYTES + GCM_IV_BYTES + AUTOFILL_INDEX_KEY_BYTES + GCM_TAG_BYTES

        private const val BACKEND_TAG_STRONGBOX = 1
        private const val BACKEND_TAG_TEE = 2
        private val MAGIC = byteArrayOf(0x41, 0x56, 0x53, 0x42) // "AVSB"

        private const val FILE_AUTOFILL_KEY = "autofill_index_key.wrap"
        private const val FILE_AUTOFILL_INDEX = "autofill_index.enc.wrap"
        private const val FILE_VAULT_ID = "autofill_vault_id.txt"
        private const val FILE_BACKEND = "autofill_keystore_backend.txt"
    }

    private val appContext = context.applicationContext
    private val baseDir: File
        get() = appContext.noBackupFilesDir

    @Volatile
    private var backendIdentifier: String = BACKEND_TEE_FALLBACK

    init {
        restoreBackendIdentifier()
    }

    /** Active wrapping-key backend: `strongbox` or `tee_fallback`. */
    fun backendIdentifier(): String = backendIdentifier

    fun storeAutofillIndexKey(indexKey: ByteArray) {
        require(indexKey.size == AUTOFILL_INDEX_KEY_BYTES) {
            "autofill_index_key must be 32 bytes"
        }
        sealToFile(File(baseDir, FILE_AUTOFILL_KEY), indexKey, MAX_SEALED_KEY_BYTES)
    }

    fun loadAutofillIndexKey(): ByteArray {
        val key = unsealFromFile(File(baseDir, FILE_AUTOFILL_KEY), AUTOFILL_INDEX_KEY_BYTES)
        check(key.size == AUTOFILL_INDEX_KEY_BYTES) {
            "sealed autofill_index_key must be 32 bytes"
        }
        return key
    }

    fun storeAutofillIndexBlob(blob: ByteArray) {
        require(blob.isNotEmpty() && blob.size <= MAX_AUTOFILL_INDEX_BYTES) {
            "autofill_index.enc must be within 1..$MAX_AUTOFILL_INDEX_BYTES bytes"
        }
        sealToFile(
            File(baseDir, FILE_AUTOFILL_INDEX),
            blob,
            HEADER_BYTES + GCM_IV_BYTES + MAX_AUTOFILL_INDEX_BYTES + GCM_TAG_BYTES,
        )
    }

    fun loadAutofillIndexBlob(): ByteArray {
        val blob = unsealFromFile(File(baseDir, FILE_AUTOFILL_INDEX), MAX_AUTOFILL_INDEX_BYTES)
        require(blob.isNotEmpty() && blob.size <= MAX_AUTOFILL_INDEX_BYTES) {
            "unsealed autofill_index.enc exceeds the 10 MiB budget"
        }
        return blob
    }

    /** Stores the non-secret `vault_id` AAD identifier next to the sealed autofill files. */
    fun storeVaultId(vaultId: String) {
        require(vaultId.isNotBlank() && vaultId.toByteArray(Charsets.UTF_8).size <= 4096) {
            "vault_id must be within 1..4096 UTF-8 bytes"
        }
        writeAtomically(File(baseDir, FILE_VAULT_ID), vaultId.toByteArray(Charsets.UTF_8))
    }

    fun loadVaultId(): String {
        val file = File(baseDir, FILE_VAULT_ID)
        check(file.isFile && file.length() in 1L..4096L) {
            "autofill vault_id metadata is missing"
        }
        return file.readText(Charsets.UTF_8)
    }

    private fun sealToFile(file: File, plaintext: ByteArray, maxSealedBytes: Int) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val iv = cipher.iv
        check(iv.size == GCM_IV_BYTES) { "unexpected GCM IV length: ${iv.size}" }
        val ciphertext = cipher.doFinal(plaintext)
        val sealedSize = HEADER_BYTES + iv.size + ciphertext.size
        check(sealedSize <= maxSealedBytes) { "sealed autofill payload exceeds the size budget" }

        val sealed = ByteArray(sealedSize)
        MAGIC.copyInto(sealed, 0)
        sealed[4] = if (backendIdentifier == BACKEND_STRONGBOX) {
            BACKEND_TAG_STRONGBOX.toByte()
        } else {
            BACKEND_TAG_TEE.toByte()
        }
        sealed[5] = iv.size.toByte()
        iv.copyInto(sealed, HEADER_BYTES)
        ciphertext.copyInto(sealed, HEADER_BYTES + iv.size)
        writeAtomically(file, sealed)
    }

    private fun unsealFromFile(file: File, maxPlainBytes: Int): ByteArray {
        check(file.isFile) { "sealed autofill file is missing: ${file.name}" }
        val maxSealedBytes = HEADER_BYTES + GCM_IV_BYTES + maxPlainBytes + GCM_TAG_BYTES
        check(file.length() in MIN_SEALED_BYTES.toLong()..maxSealedBytes.toLong()) {
            "sealed autofill file size out of bounds: ${file.name}"
        }
        val sealed = file.readBytes()
        check(sealed.size in MIN_SEALED_BYTES..maxSealedBytes) {
            "sealed autofill file size out of bounds: ${file.name}"
        }
        for (index in MAGIC.indices) {
            check(sealed[index] == MAGIC[index]) { "sealed autofill file magic mismatch" }
        }
        val backendTag = sealed[4].toInt() and 0xFF
        check(backendTag == BACKEND_TAG_STRONGBOX || backendTag == BACKEND_TAG_TEE) {
            "unknown AndroidKeyStore backend tag"
        }
        val ivLength = sealed[5].toInt() and 0xFF
        check(ivLength == GCM_IV_BYTES) { "unexpected GCM IV length in sealed file" }
        backendIdentifier = if (backendTag == BACKEND_TAG_STRONGBOX) {
            BACKEND_STRONGBOX
        } else {
            BACKEND_TEE_FALLBACK
        }

        val iv = sealed.copyOfRange(HEADER_BYTES, HEADER_BYTES + ivLength)
        val ciphertext = sealed.copyOfRange(HEADER_BYTES + ivLength, sealed.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateSecretKey(),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        val plaintext = cipher.doFinal(ciphertext)
        check(plaintext.size <= maxPlainBytes) { "unsealed autofill payload exceeds the size budget" }
        return plaintext
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) {
            return existing
        }
        return try {
            generateKey(strongBox = true).also { recordBackend(BACKEND_STRONGBOX) }
        } catch (strongBoxUnavailable: StrongBoxUnavailableException) {
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
            generateKey(strongBox = false).also { recordBackend(BACKEND_TEE_FALLBACK) }
        }
    }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
        if (strongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun recordBackend(backend: String) {
        backendIdentifier = backend
        writeAtomically(
            File(baseDir, FILE_BACKEND),
            backend.toByteArray(Charsets.UTF_8),
        )
    }

    private fun restoreBackendIdentifier() {
        val file = File(baseDir, FILE_BACKEND)
        if (!file.isFile) {
            return
        }
        val stored = runCatching { file.readText(Charsets.UTF_8).trim() }.getOrNull()
        if (stored == BACKEND_STRONGBOX) {
            backendIdentifier = BACKEND_STRONGBOX
        } else if (stored == BACKEND_TEE_FALLBACK) {
            backendIdentifier = BACKEND_TEE_FALLBACK
        }
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        val dir = target.parentFile ?: error("missing parent directory for ${target.name}")
        if (!dir.exists() && !dir.mkdirs()) {
            error("unable to create app-private no-backup directory")
        }
        val temp = File(dir, "${target.name}.tmp")
        try {
            FileOutputStream(temp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            if (target.exists() && !target.delete()) {
                error("unable to replace ${target.name}")
            }
            if (!temp.renameTo(target)) {
                error("unable to commit ${target.name}")
            }
        } finally {
            if (temp.exists()) {
                temp.delete()
            }
        }
    }
}
