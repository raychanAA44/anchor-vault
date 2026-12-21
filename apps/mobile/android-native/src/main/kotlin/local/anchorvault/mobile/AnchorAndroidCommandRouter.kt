package local.anchorvault.mobile

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.Arrays
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/** Injectable host surface implemented by [AnchorAndroidPlugin] (keeps the router pure JVM testable). */
interface AnchorAndroidCommandHost {
    fun requestBiometricUnlock(onResult: (Map<String, Any?>) -> Unit)
    fun setFlagSecure(enabled: Boolean): Boolean
    fun writeSensitiveClipboard(label: String, plainValue: String): Boolean
    fun wipeSensitiveClipboard(reason: String): Boolean
    fun syncAutofillIndex(dek: ByteArray, hkdfSalt: ByteArray?, vaultId: String, autofillIndexEnc: ByteArray): Map<String, Any>
    fun updateCountdownNotification(active: Boolean, remainingSec: Int, label: String): Boolean
    fun getSystemVpnStatus(): Map<String, Any>
    fun openQrScanner(rawPayload: String): Map<String, Any>
    fun shamirSplit(secret: ByteArray, thresholdM: Int, totalSharesN: Int, vaultIdPrefix: String): String
    fun shamirRecover(sharesJson: String): ByteArray
    fun decodeSdJwt(sdJwt: String): String
}

/**
 * JSON router for all 11 `plugin:anchor-android|*` commands (`androidBridge.ts` / `mobileR6Bridge.ts`).
 * Unknown commands / invalid arguments fail closed with `{ "ok": false, "code", "message" }`;
 * sensitive buffers are wiped via `Arrays.fill(..., 0)` in `finally` blocks.
 */
class AnchorAndroidCommandRouter(private val host: AnchorAndroidCommandHost) {
    companion object {
        const val PREFIX = "plugin:anchor-android|"
        const val CMD_REQUEST_BIOMETRIC_UNLOCK = "requestBiometricUnlock"
        const val CMD_SET_FLAG_SECURE = "setFlagSecure"
        const val CMD_WRITE_SENSITIVE_CLIPBOARD = "writeSensitiveClipboard"
        const val CMD_WIPE_SENSITIVE_CLIPBOARD = "wipeSensitiveClipboard"
        const val CMD_SYNC_AUTOFILL_INDEX = "syncAutofillIndex"
        const val CMD_UPDATE_COUNTDOWN_NOTIFICATION = "updateCountdownNotification"
        const val CMD_GET_SYSTEM_VPN_STATUS = "getSystemVpnStatus"
        const val CMD_OPEN_QR_SCANNER = "openQrScanner"
        const val CMD_SHAMIR_SPLIT = "shamirSplit"
        const val CMD_SHAMIR_RECOVER = "shamirRecover"
        const val CMD_DECODE_SD_JWT = "decodeSdJwt"
        private const val MAX_PAYLOAD_CHARS = 16 * 1024 * 1024
        private const val MAX_COUNTDOWN_SECONDS = 86_400
        private const val MAX_SECRET_BYTES = 4096
        private const val MAX_INDEX_BYTES = 10 * 1024 * 1024
        private const val MAX_QR_CHARS = 8_192
        private const val MAX_SD_JWT_BYTES = 256 * 1024
        private const val MAX_SHARE_TEXT_CHARS = 16 * 1024
        private const val MAX_PREFIX_BYTES = 64
        private const val MAX_CLIPBOARD_TEXT_CHARS = 64 * 1024
        private const val MAX_LABEL_CHARS = 128
        private const val MAX_MESSAGE_CHARS = 300
        private const val PAPER_CARD_HEADER = "ANCHOR-VAULT SHAMIR SHARE CARD v1"
    }
    /** Sync dispatch; async-only `requestBiometricUnlock` returns a structured pending result if unresolved. */
    fun dispatch(command: String, payloadJson: String?): String {
        var immediate: String? = null
        dispatchAsync(command, payloadJson) { immediate = it }
        return immediate ?: JSONObject()
            .put("ok", false).put("mode", "android_biometric_prompt")
            .put("reason", "biometric_prompt_pending").toString()
    }
    /** Dispatch entry point used by the Tauri plugin bridge (supports async callbacks). */
    fun dispatchAsync(command: String, payloadJson: String?, onResult: (String) -> Unit) {
        val payload = try {
            parsePayload(payloadJson)
        } catch (error: InvalidCommandException) {
            onResult(errorJson(error.code, safeMessage(error)))
            return
        }
        try {
            when (normalizeCommand(command)) {
                CMD_REQUEST_BIOMETRIC_UNLOCK -> {
                    val delivered = AtomicBoolean(false)
                    host.requestBiometricUnlock { result ->
                        if (delivered.compareAndSet(false, true)) {
                            onResult(runCatching { biometricJson(result) }
                                .getOrElse { errorJson("command_failed", safeMessage(it)) })
                        }
                    }
                }
                CMD_SET_FLAG_SECURE -> onResult(setFlagSecure(payload))
                CMD_WRITE_SENSITIVE_CLIPBOARD -> onResult(writeSensitiveClipboard(payload))
                CMD_WIPE_SENSITIVE_CLIPBOARD -> onResult(wipeSensitiveClipboard(payload))
                CMD_SYNC_AUTOFILL_INDEX -> onResult(syncAutofillIndex(payload))
                CMD_UPDATE_COUNTDOWN_NOTIFICATION -> onResult(updateCountdownNotification(payload))
                CMD_GET_SYSTEM_VPN_STATUS -> onResult(getSystemVpnStatus())
                CMD_OPEN_QR_SCANNER -> onResult(openQrScanner(payload))
                CMD_SHAMIR_SPLIT -> onResult(shamirSplit(payload))
                CMD_SHAMIR_RECOVER -> onResult(shamirRecover(payload))
                CMD_DECODE_SD_JWT -> onResult(decodeSdJwt(payload))
                else -> onResult(errorJson("unknown_command", "Unknown anchor-android command"))
            }
        } catch (error: InvalidCommandException) {
            onResult(errorJson(error.code, safeMessage(error)))
        } catch (error: IllegalArgumentException) {
            onResult(errorJson("invalid_argument", safeMessage(error)))
        } catch (error: Exception) {
            onResult(errorJson("command_failed", safeMessage(error)))
        } catch (error: LinkageError) {
            onResult(errorJson("command_failed", "Native anchor-mobile-ffi bridge unavailable"))
        }
    }
    private fun normalizeCommand(command: String): String {
        val trimmed = command.trim()
        return if (trimmed.startsWith(PREFIX)) trimmed.substring(PREFIX.length) else trimmed
    }
    private fun parsePayload(payloadJson: String?): JSONObject {
        if (payloadJson == null || payloadJson.isBlank()) return JSONObject()
        val trimmed = payloadJson.trim()
        if (trimmed.length > MAX_PAYLOAD_CHARS) invalid("Payload exceeds the size limit")
        return try {
            JSONObject(trimmed)
        } catch (error: JSONException) {
            throw InvalidCommandException("invalid_payload", "Malformed JSON payload")
        }
    }
    private fun biometricJson(result: Map<String, Any?>): String {
        val obj = mapToJsonObject(result)
        if (!obj.has("ok")) obj.put("ok", false)
        if (!obj.has("mode") || obj.optString("mode").isBlank()) obj.put("mode", "android_biometric_prompt")
        return obj.toString()
    }
    private fun setFlagSecure(payload: JSONObject): String {
        val enabled = requireBoolean(payload, "enabled")
        return JSONObject().put("ok", host.setFlagSecure(enabled)).put("enabled", enabled).toString()
    }
    private fun writeSensitiveClipboard(payload: JSONObject): String {
        val text = rawString(payload, "text")
        if (text.isBlank()) invalid("text must not be blank")
        if (text.length > MAX_CLIPBOARD_TEXT_CHARS) invalid("text exceeds the size limit")
        if (payload.has("ttlSeconds") && !payload.isNull("ttlSeconds")) {
            val ttl = requireInt(payload, "ttlSeconds")
            if (ttl !in 1..MAX_COUNTDOWN_SECONDS) invalid("ttlSeconds must be within 1..$MAX_COUNTDOWN_SECONDS")
        }
        val label = optionalTrimmedString(payload, "label") ?: "Anchor Vault"
        if (label.length > MAX_LABEL_CHARS) invalid("label is too long")
        return JSONObject().put("ok", host.writeSensitiveClipboard(label, text)).toString()
    }
    private fun wipeSensitiveClipboard(payload: JSONObject): String {
        val reason = optionalTrimmedString(payload, "reason") ?: "lock_or_mask"
        if (reason.length > 256) invalid("reason is too long")
        return JSONObject().put("ok", host.wipeSensitiveClipboard(reason)).toString()
    }
    private fun syncAutofillIndex(payload: JSONObject): String {
        val vaultId = trimmedString(payload, "vaultId")
        if (vaultId.toByteArray(Charsets.UTF_8).size > 4096) invalid("vaultId is too long")
        val dek = decodeBase64Field(payload, "dekB64")
        var salt: ByteArray? = null
        var blob: ByteArray? = null
        try {
            if (dek.size != 32) invalid("dekB64 must decode to 32 bytes")
            val decodedBlob = decodeBase64Field(payload, "indexBlobB64")
            blob = decodedBlob
            if (decodedBlob.isEmpty() || decodedBlob.size > MAX_INDEX_BYTES) {
                invalid("indexBlobB64 must decode to 1..$MAX_INDEX_BYTES bytes")
            }
            val saltB64 = optionalTrimmedString(payload, "hkdfSaltB64")
            salt = if (saltB64 == null) null else decodeBase64Text(saltB64, "hkdfSaltB64")
            if (salt != null && salt.size != 16) invalid("hkdfSaltB64 must decode to 16 bytes")
            val result = host.syncAutofillIndex(dek, salt, vaultId, decodedBlob)
            val ok = result["ok"] as? Boolean ?: false
            val backend = (result["keystoreBackend"] as? String)?.takeIf { it.isNotBlank() } ?: "unknown"
            return JSONObject().put("ok", ok).put("keystoreBackend", backend).toString()
        } finally {
            Arrays.fill(dek, 0.toByte())
            salt?.let { Arrays.fill(it, 0.toByte()) }
            blob?.let { Arrays.fill(it, 0.toByte()) }
        }
    }
    private fun updateCountdownNotification(payload: JSONObject): String {
        val active = requireBoolean(payload, "active")
        val remaining = if (payload.has("remainingSeconds") && !payload.isNull("remainingSeconds")) {
            requireInt(payload, "remainingSeconds")
        } else {
            0
        }
        if (remaining !in 0..MAX_COUNTDOWN_SECONDS) invalid("remainingSeconds must be within 0..$MAX_COUNTDOWN_SECONDS")
        if (payload.has("totalSeconds") && !payload.isNull("totalSeconds")) {
            val total = requireInt(payload, "totalSeconds")
            if (total !in 0..MAX_COUNTDOWN_SECONDS) invalid("totalSeconds must be within 0..$MAX_COUNTDOWN_SECONDS")
        }
        val title = optionalTrimmedString(payload, "title") ?: ""
        if (title.length > MAX_LABEL_CHARS) invalid("title is too long")
        val effectiveRemaining = if (active) remaining else 0
        val effectiveTitle = if (active) title else ""
        val updated = host.updateCountdownNotification(active, effectiveRemaining, effectiveTitle)
        return JSONObject().put("ok", updated).put("active", active)
            .put("remainingSeconds", effectiveRemaining).toString()
    }
    private fun getSystemVpnStatus(): String {
        val active = host.getSystemVpnStatus()["active"] as? Boolean ?: false
        return JSONObject().put("active", active)
            .put("transport", if (active) "tun_vpn" else "none")
            .put("source", "android_connectivity_manager").toString()
    }
    private fun openQrScanner(payload: JSONObject): String {
        val rawPayload = trimmedString(payload, "rawPayload")
        if (rawPayload.length > MAX_QR_CHARS) invalid("rawPayload exceeds $MAX_QR_CHARS characters")
        return mapToJsonObject(host.openQrScanner(rawPayload)).toString()
    }
    private fun shamirSplit(payload: JSONObject): String {
        val threshold = requireInt(payload, "threshold")
        val totalShares = requireInt(payload, "totalShares")
        if (threshold < 2 || totalShares < threshold || totalShares > 16) {
            invalid("threshold must satisfy 2 <= threshold <= totalShares <= 16")
        }
        val prefix = resolveVaultPrefix(payload)
        val secret = decodeBase64Field(payload, "secretB64")
        try {
            if (secret.isEmpty() || secret.size > MAX_SECRET_BYTES) {
                invalid("secretB64 must decode to 1..$MAX_SECRET_BYTES bytes")
            }
            val raw = host.shamirSplit(secret, threshold, totalShares, prefix)
            val parsed = try {
                JSONObject(raw)
            } catch (error: JSONException) {
                failed("shamirSplit returned malformed JSON")
            }
            val shares = parsed.optJSONArray("shares") ?: failed("shamirSplit response is missing shares")
            if (shares.length() != totalShares) failed("shamirSplit response share count mismatch")
            for (index in 0 until shares.length()) {
                val share = shares.optJSONObject(index) ?: failed("shamirSplit share entry is malformed")
                if (share.optString("share_b64").isBlank() || share.optString("paper_card").isBlank()) {
                    failed("shamirSplit share entry is incomplete")
                }
            }
            return raw
        } finally {
            Arrays.fill(secret, 0.toByte())
        }
    }
    private fun resolveVaultPrefix(payload: JSONObject): String {
        val raw = when {
            payload.has("vaultPrefix") && !payload.isNull("vaultPrefix") -> payload.opt("vaultPrefix")
            payload.has("vaultIdPrefix") && !payload.isNull("vaultIdPrefix") -> payload.opt("vaultIdPrefix")
            else -> null
        } ?: return "vault"
        if (raw !is String) invalid("vaultPrefix must be a string")
        val prefix = raw.trim().ifEmpty { "vault" }
        if (prefix.toByteArray(Charsets.UTF_8).size > MAX_PREFIX_BYTES) invalid("vaultPrefix is too long")
        return prefix
    }
    private fun shamirRecover(payload: JSONObject): String {
        if (!payload.has("sharesB64") || payload.isNull("sharesB64")) invalid("sharesB64 is required")
        val rawShares = payload.opt("sharesB64")
        if (rawShares !is JSONArray) invalid("sharesB64 must be an array of strings")
        if (rawShares.length() !in 1..16) invalid("sharesB64 must contain 1..16 shares")
        val shares = ArrayList<String>(rawShares.length())
        for (index in 0 until rawShares.length()) {
            val item = rawShares.opt(index)
            if (item !is String) invalid("sharesB64 entries must be strings")
            val trimmed = item.trim()
            if (trimmed.isEmpty()) invalid("sharesB64 entries must not be blank")
            if (trimmed.length > MAX_SHARE_TEXT_CHARS) invalid("sharesB64 entry exceeds the size limit")
            shares.add(trimmed)
        }
        val requestArray = JSONArray()
        for (share in shares) requestArray.put(share)
        val recovered = host.shamirRecover(JSONObject().put("shares_b64", requestArray).toString())
        try {
            if (recovered.isEmpty() || recovered.size > MAX_SECRET_BYTES) {
                failed("shamirRecover returned invalid secret length")
            }
            val meta = deriveShareMeta(shares)
            return JSONObject()
                .put("secret_b64", Base64.getEncoder().encodeToString(recovered))
                .put("secret_len", recovered.size)
                .put("share_count", shares.size)
                .put("threshold", meta?.first ?: 0)
                .put("total_shares", meta?.second ?: 0)
                .toString()
        } finally {
            Arrays.fill(recovered, 0.toByte())
        }
    }
    private fun deriveShareMeta(shares: List<String>): Pair<Int, Int>? {
        for (share in shares) {
            val meta = parseShareMeta(share)
            if (meta != null) return meta
        }
        return null
    }
    private fun parseShareMeta(share: String): Pair<Int, Int>? {
        if (share.startsWith(PAPER_CARD_HEADER)) {
            var threshold: Int? = null
            var total: Int? = null
            for (line in share.lineSequence()) {
                val trimmed = line.trim()
                if (trimmed.startsWith("threshold:")) {
                    threshold = trimmed.substringAfter("threshold:").trim().toIntOrNull()
                } else if (trimmed.startsWith("total:")) {
                    total = trimmed.substringAfter("total:").trim().toIntOrNull()
                }
            }
            if (threshold != null && total != null) return threshold to total
        }
        val bytes = try {
            Base64.getDecoder().decode(share)
        } catch (error: IllegalArgumentException) {
            return null
        }
        try {
            if (bytes.size >= 8 && bytes[0] == 'A'.code.toByte() && bytes[1] == 'V'.code.toByte() &&
                bytes[2] == 'S'.code.toByte() && bytes[3] == 'H'.code.toByte()
            ) {
                val threshold = bytes[5].toInt() and 0xFF
                val total = bytes[6].toInt() and 0xFF
                if (threshold >= 2 && total >= threshold && total <= 16) return threshold to total
            }
            return null
        } finally {
            Arrays.fill(bytes, 0.toByte())
        }
    }
    private fun decodeSdJwt(payload: JSONObject): String {
        val token = trimmedString(payload, "token")
        if (token.toByteArray(Charsets.UTF_8).size > MAX_SD_JWT_BYTES) invalid("token exceeds $MAX_SD_JWT_BYTES bytes")
        val raw = host.decodeSdJwt(token)
        val parsed = try {
            JSONObject(raw)
        } catch (error: JSONException) {
            failed("decodeSdJwt returned malformed JSON")
        }
        if (parsed.opt("signature_checked") != false) failed("decodeSdJwt response must declare signature_checked=false")
        if (parsed.opt("disclosures") !is JSONArray) failed("decodeSdJwt response is missing disclosures")
        if (parsed.optString("sd_alg").isBlank()) failed("decodeSdJwt response is missing sd_alg")
        return raw
    }
    private fun requireBoolean(payload: JSONObject, key: String): Boolean {
        if (!payload.has(key) || payload.isNull(key)) invalid("$key is required")
        val value = payload.opt(key)
        if (value !is Boolean) invalid("$key must be a boolean")
        return value
    }
    private fun requireInt(payload: JSONObject, key: String): Int {
        if (!payload.has(key) || payload.isNull(key)) invalid("$key is required")
        val value = payload.opt(key)
        if (value !is Number) invalid("$key must be an integer")
        val asDouble = value.toDouble()
        if (asDouble.isNaN() || asDouble.isInfinite() || asDouble != Math.floor(asDouble) ||
            asDouble < Int.MIN_VALUE.toDouble() || asDouble > Int.MAX_VALUE.toDouble()
        ) {
            invalid("$key must be an integer")
        }
        return asDouble.toInt()
    }
    private fun rawString(payload: JSONObject, key: String): String {
        if (!payload.has(key) || payload.isNull(key)) invalid("$key is required")
        val value = payload.opt(key)
        if (value !is String) invalid("$key must be a string")
        if (value.isEmpty()) invalid("$key must not be empty")
        return value
    }
    private fun trimmedString(payload: JSONObject, key: String): String {
        val trimmed = rawString(payload, key).trim()
        if (trimmed.isEmpty()) invalid("$key must not be blank")
        return trimmed
    }
    private fun optionalTrimmedString(payload: JSONObject, key: String): String? {
        if (!payload.has(key) || payload.isNull(key)) return null
        val value = payload.opt(key)
        if (value !is String) invalid("$key must be a string")
        return value.trim().ifEmpty { null }
    }
    private fun decodeBase64Field(payload: JSONObject, key: String): ByteArray =
        decodeBase64Text(trimmedString(payload, key), key)
    private fun decodeBase64Text(value: String, field: String): ByteArray = try {
        Base64.getDecoder().decode(value)
    } catch (error: IllegalArgumentException) {
        invalid("$field must be valid Base64")
    }
    private fun mapToJsonObject(values: Map<String, Any?>): JSONObject {
        val obj = JSONObject()
        for ((key, value) in values) {
            when (value) {
                null -> Unit
                is Map<*, *> -> obj.put(key, mapToJsonObject(value.entries.associate { it.key.toString() to it.value }))
                is Iterable<*> -> {
                    val array = JSONArray()
                    for (item in value) if (item != null) array.put(item)
                    obj.put(key, array)
                }
                else -> obj.put(key, value)
            }
        }
        return obj
    }
    private fun errorJson(code: String, message: String): String =
        JSONObject().put("ok", false).put("code", code).put("message", message).toString()
    private fun safeMessage(error: Throwable): String {
        val message = error.message?.trim()
        return if (message.isNullOrEmpty()) "Command failed" else message.take(MAX_MESSAGE_CHARS)
    }
    private fun invalid(message: String): Nothing = throw InvalidCommandException("invalid_argument", message)
    private fun failed(message: String): Nothing = throw InvalidCommandException("command_failed", message)
    private class InvalidCommandException(val code: String, message: String) : Exception(message)
}
