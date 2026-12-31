package local.anchorvault.mobile

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Base64

private var passedCases = 0

private fun pass(name: String) {
    passedCases += 1
    println("PASS $name")
}

private fun check(condition: Boolean, message: String) {
    if (!condition) throw AssertionError(message)
}

private fun assertError(json: String, expectedCode: String, label: String) {
    val obj = JSONObject(json)
    check(!obj.optBoolean("ok", true), "$label: expected ok=false, got $json")
    check(obj.optString("code") == expectedCode, "$label: expected code=$expectedCode, got $json")
    check(obj.optString("message").isNotBlank(), "$label: expected non-blank message, got $json")
}

private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
private fun b64(text: String): String = b64(text.toByteArray(Charsets.UTF_8))
private fun isZeroed(bytes: ByteArray?): Boolean = bytes != null && bytes.all { it == 0.toByte() }

private fun payload(vararg pairs: Pair<String, Any?>): String {
    val obj = JSONObject()
    for ((key, value) in pairs) obj.put(key, value)
    return obj.toString()
}

private fun paperCard(threshold: Int, total: Int, index: Int): String =
    "ANCHOR-VAULT SHAMIR SHARE CARD v1\nversion: 1\nthreshold: $threshold\ntotal: $total\n" +
        "index: $index\nvault_prefix: vault\ncrc32: 00000000\nsha256: ${"0".repeat(64)}\n" +
        "share_b64: ${b64("share-$index")}\n"

private fun splitResponseJson(threshold: Int, total: Int, prefix: String): String {
    val shares = JSONArray()
    for (index in 1..total) {
        shares.put(
            JSONObject()
                .put("version", 1)
                .put("threshold", threshold)
                .put("total_shares", total)
                .put("share_index", index)
                .put("vault_id_prefix", prefix)
                .put("share_b64", b64("share-$index"))
                .put("paper_card", paperCard(threshold, total, index))
                .put("sha256_hex", "0".repeat(64))
        )
    }
    return JSONObject()
        .put("version", 1).put("threshold", threshold).put("total_shares", total)
        .put("vault_id_prefix", prefix).put("shares", shares).toString()
}

private fun sdJwtResponseJson(): String {
    val disclosure = JSONObject()
        .put("index", 0).put("digest_b64u", "digest-1").put("matched", true)
        .put("salt", "salt-1").put("claim_name", "email").put("claim_value", "user@example.test")
    return JSONObject()
        .put("issuer_header", JSONObject().put("alg", "ES256"))
        .put("issuer_payload", JSONObject().put("sub", "user-1").put("_sd_alg", "sha-256"))
        .put("disclosures", JSONArray().put(disclosure))
        .put("expected_digests", JSONArray().put("digest-1"))
        .put("unmatched_digests", JSONArray())
        .put("matched_disclosure_count", 1)
        .put("unmatched_disclosure_count", 0)
        .put("all_disclosures_matched", true)
        .put("all_digests_matched", true)
        .put("key_binding_present", false)
        .put("sd_alg", "sha-256")
        .put("signature_checked", false)
        .toString()
}

private class FakeHost : AnchorAndroidCommandHost {
    var biometricResult: Map<String, Any?>? = mapOf("ok" to true, "mode" to "android_biometric_prompt")
    var biometricDeferred = false
    var pendingBiometricCallback: ((Map<String, Any?>) -> Unit)? = null
    var lastFlagSecure: Boolean? = null
    var lastClipboardLabel: String? = null
    var lastClipboardText: String? = null
    var lastWipeReason: String? = null
    var lastSyncVaultId: String? = null
    var lastSyncDek: ByteArray? = null
    var lastSyncSalt: ByteArray? = null
    var lastSyncBlob: ByteArray? = null
    var lastSyncDekSize = -1
    var lastSyncSaltSize: Int? = null
    var lastSyncBlobSize = -1
    var syncBackend = "strongbox"
    var lastNotificationActive: Boolean? = null
    var lastNotificationRemaining: Int? = null
    var lastNotificationLabel: String? = null
    var vpnActive = true
    var qrResult: Map<String, Any> = mapOf("kind" to "otpauth")
    var qrFailure: String? = null
    var lastQrPayload: String? = null
    var lastSplitSecret: ByteArray? = null
    var lastSplitSecretPreview: String? = null
    var lastSplitThreshold = -1
    var lastSplitTotal = -1
    var lastSplitPrefix: String? = null
    var splitResponse = ""
    var lastRecoverRequest: String? = null
    var recoverResponse = ByteArray(0)
    var lastSdJwtToken: String? = null
    var sdJwtResponse = ""

    override fun requestBiometricUnlock(onResult: (Map<String, Any?>) -> Unit) {
        if (biometricDeferred) {
            pendingBiometricCallback = onResult
        } else {
            biometricResult?.let(onResult)
        }
    }

    override fun setFlagSecure(enabled: Boolean): Boolean {
        lastFlagSecure = enabled
        return true
    }

    override fun writeSensitiveClipboard(label: String, plainValue: String): Boolean {
        lastClipboardLabel = label
        lastClipboardText = plainValue
        return true
    }

    override fun wipeSensitiveClipboard(reason: String): Boolean {
        lastWipeReason = reason
        return true
    }

    override fun syncAutofillIndex(
        dek: ByteArray,
        hkdfSalt: ByteArray?,
        vaultId: String,
        autofillIndexEnc: ByteArray,
    ): Map<String, Any> {
        lastSyncVaultId = vaultId
        lastSyncDek = dek
        lastSyncSalt = hkdfSalt
        lastSyncBlob = autofillIndexEnc
        lastSyncDekSize = dek.size
        lastSyncSaltSize = hkdfSalt?.size
        lastSyncBlobSize = autofillIndexEnc.size
        return mapOf("ok" to true, "keystoreBackend" to syncBackend)
    }

    override fun updateCountdownNotification(active: Boolean, remainingSec: Int, label: String): Boolean {
        lastNotificationActive = active
        lastNotificationRemaining = remainingSec
        lastNotificationLabel = label
        return true
    }

    override fun getSystemVpnStatus(): Map<String, Any> = mapOf(
        "active" to vpnActive,
        "transport" to if (vpnActive) "tun_vpn" else "none",
        "source" to "android_connectivity_manager",
    )

    override fun openQrScanner(rawPayload: String): Map<String, Any> {
        lastQrPayload = rawPayload
        qrFailure?.let { throw IllegalArgumentException(it) }
        return qrResult
    }

    override fun shamirSplit(secret: ByteArray, thresholdM: Int, totalSharesN: Int, vaultIdPrefix: String): String {
        lastSplitSecret = secret
        lastSplitSecretPreview = String(secret, Charsets.UTF_8)
        lastSplitThreshold = thresholdM
        lastSplitTotal = totalSharesN
        lastSplitPrefix = vaultIdPrefix
        return splitResponse
    }

    override fun shamirRecover(sharesJson: String): ByteArray {
        lastRecoverRequest = sharesJson
        return recoverResponse
    }

    override fun decodeSdJwt(sdJwt: String): String {
        lastSdJwtToken = sdJwt
        return sdJwtResponse
    }
}

private fun testBiometric() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val ok = JSONObject(router.dispatch("plugin:anchor-android|requestBiometricUnlock", "{}"))
    check(ok.getBoolean("ok") && ok.getString("mode") == "android_biometric_prompt", "biometric success: $ok")
    host.biometricResult = mapOf("ok" to true)
    val defaulted = JSONObject(router.dispatch("plugin:anchor-android|requestBiometricUnlock", null))
    check(defaulted.getString("mode") == "android_biometric_prompt", "biometric default mode: $defaulted")
    host.biometricResult = mapOf(
        "ok" to false,
        "mode" to "android_biometric_prompt",
        "reason" to "biometric_strong_unavailable",
    )
    val failed = JSONObject(router.dispatch("plugin:anchor-android|requestBiometricUnlock", "{}"))
    check(!failed.getBoolean("ok") && failed.getString("reason") == "biometric_strong_unavailable", "biometric failure: $failed")
    host.biometricDeferred = true
    val pending = JSONObject(router.dispatch("plugin:anchor-android|requestBiometricUnlock", "{}"))
    check(!pending.getBoolean("ok") && pending.getString("reason") == "biometric_prompt_pending", "biometric pending: $pending")
    var delivered: String? = null
    var deliveries = 0
    router.dispatchAsync("plugin:anchor-android|requestBiometricUnlock", "{}") {
        delivered = it
        deliveries += 1
    }
    check(delivered == null, "deferred biometric must not deliver synchronously")
    host.pendingBiometricCallback?.invoke(mapOf("ok" to true, "mode" to "android_biometric_prompt"))
    host.pendingBiometricCallback?.invoke(mapOf("ok" to false, "mode" to "android_biometric_prompt"))
    val asyncResult = JSONObject(delivered ?: "{}")
    check(asyncResult.getBoolean("ok") && deliveries == 1, "async biometric single delivery: $delivered")
    pass("requestBiometricUnlock")
}

private fun testFlagSecure() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val on = JSONObject(router.dispatch("plugin:anchor-android|setFlagSecure", payload("enabled" to true)))
    check(on.getBoolean("ok") && on.getBoolean("enabled") && host.lastFlagSecure == true, "flag secure on: $on")
    val off = JSONObject(router.dispatch("plugin:anchor-android|setFlagSecure", payload("enabled" to false)))
    check(off.getBoolean("ok") && !off.getBoolean("enabled") && host.lastFlagSecure == false, "flag secure off: $off")
    assertError(router.dispatch("plugin:anchor-android|setFlagSecure", "{}"), "invalid_argument", "flag secure missing")
    assertError(
        router.dispatch("plugin:anchor-android|setFlagSecure", payload("enabled" to "true")),
        "invalid_argument",
        "flag secure non-boolean",
    )
    val alias = JSONObject(router.dispatch("setFlagSecure", payload("enabled" to true)))
    check(alias.getBoolean("ok"), "bare command alias: $alias")
    pass("setFlagSecure")
}

private fun testClipboard() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val write = JSONObject(router.dispatch(
        "plugin:anchor-android|writeSensitiveClipboard",
        payload("text" to "correct horse", "ttlSeconds" to 30),
    ))
    check(write.getBoolean("ok") && write.length() == 1, "clipboard write response: $write")
    check(host.lastClipboardText == "correct horse" && host.lastClipboardLabel == "Anchor Vault", "clipboard args")
    router.dispatch("plugin:anchor-android|writeSensitiveClipboard", payload("text" to "otp", "label" to "OTP"))
    check(host.lastClipboardLabel == "OTP", "clipboard custom label")
    assertError(
        router.dispatch("plugin:anchor-android|writeSensitiveClipboard", payload("text" to "")),
        "invalid_argument",
        "clipboard empty text",
    )
    assertError(router.dispatch("plugin:anchor-android|writeSensitiveClipboard", "{}"), "invalid_argument", "clipboard missing text")
    assertError(
        router.dispatch("plugin:anchor-android|writeSensitiveClipboard", payload("text" to "x", "ttlSeconds" to 0)),
        "invalid_argument",
        "clipboard ttl zero",
    )
    assertError(
        router.dispatch("plugin:anchor-android|writeSensitiveClipboard", payload("text" to "x", "ttlSeconds" to 90000)),
        "invalid_argument",
        "clipboard ttl too large",
    )
    val wipe = JSONObject(router.dispatch("plugin:anchor-android|wipeSensitiveClipboard", "{}"))
    check(wipe.getBoolean("ok") && host.lastWipeReason == "lock_or_mask", "clipboard wipe default: $wipe")
    router.dispatch("plugin:anchor-android|wipeSensitiveClipboard", payload("reason" to "lock"))
    check(host.lastWipeReason == "lock", "clipboard wipe reason")
    pass("writeSensitiveClipboard+wipeSensitiveClipboard")
}

private fun testSyncAutofillIndex() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val dek = ByteArray(32) { (it + 1).toByte() }
    val salt = ByteArray(16) { (it + 10).toByte() }
    val blob = "AVAF-index-blob".toByteArray(Charsets.UTF_8)
    val salted = JSONObject(router.dispatch(
        "plugin:anchor-android|syncAutofillIndex",
        payload("vaultId" to "vault-1", "dekB64" to b64(dek), "hkdfSaltB64" to b64(salt), "indexBlobB64" to b64(blob)),
    ))
    check(salted.getBoolean("ok") && salted.getString("keystoreBackend") == "strongbox", "sync salted: $salted")
    check(host.lastSyncVaultId == "vault-1" && host.lastSyncDekSize == 32, "sync args")
    check(host.lastSyncSaltSize == 16 && host.lastSyncBlobSize == blob.size, "sync sizes")
    check(isZeroed(host.lastSyncDek) && isZeroed(host.lastSyncSalt) && isZeroed(host.lastSyncBlob), "sync buffers wiped")
    host.syncBackend = "tee_fallback"
    val unsalted = JSONObject(router.dispatch(
        "plugin:anchor-android|syncAutofillIndex",
        payload("vaultId" to "vault-1", "dekB64" to b64(dek), "indexBlobB64" to b64(blob)),
    ))
    check(unsalted.getBoolean("ok") && unsalted.getString("keystoreBackend") == "tee_fallback", "sync unsalted: $unsalted")
    check(host.lastSyncSalt == null && host.lastSyncSaltSize == null, "sync unsalted null salt")
    check(isZeroed(host.lastSyncDek) && isZeroed(host.lastSyncBlob), "sync unsalted wiped")
    assertError(
        router.dispatch("plugin:anchor-android|syncAutofillIndex", payload("dekB64" to b64(dek), "indexBlobB64" to b64(blob))),
        "invalid_argument", "sync missing vaultId",
    )
    assertError(
        router.dispatch("plugin:anchor-android|syncAutofillIndex", payload(
            "vaultId" to "v", "dekB64" to b64(ByteArray(31)), "indexBlobB64" to b64(blob),
        )),
        "invalid_argument", "sync dek length",
    )
    assertError(
        router.dispatch("plugin:anchor-android|syncAutofillIndex", payload(
            "vaultId" to "v", "dekB64" to b64(dek), "hkdfSaltB64" to b64(ByteArray(8)), "indexBlobB64" to b64(blob),
        )),
        "invalid_argument", "sync salt length",
    )
    assertError(
        router.dispatch("plugin:anchor-android|syncAutofillIndex", payload(
            "vaultId" to "v", "dekB64" to "%%%", "indexBlobB64" to b64(blob),
        )),
        "invalid_argument", "sync bad base64",
    )
    assertError(
        router.dispatch("plugin:anchor-android|syncAutofillIndex", payload(
            "vaultId" to "v", "dekB64" to b64(dek), "indexBlobB64" to "",
        )),
        "invalid_argument", "sync empty blob",
    )
    pass("syncAutofillIndex")
}

private fun testCountdownAndVpn() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val active = JSONObject(router.dispatch(
        "plugin:anchor-android|updateCountdownNotification",
        payload("active" to true, "title" to "Clipboard lease", "remainingSeconds" to 30, "totalSeconds" to 30),
    ))
    check(active.getBoolean("ok") && active.getBoolean("active") && active.getInt("remainingSeconds") == 30, "countdown active: $active")
    check(host.lastNotificationActive == true && host.lastNotificationRemaining == 30, "countdown host args")
    check(host.lastNotificationLabel == "Clipboard lease", "countdown label")
    val inactive = JSONObject(router.dispatch(
        "plugin:anchor-android|updateCountdownNotification", payload("active" to false),
    ))
    check(inactive.getBoolean("ok") && !inactive.getBoolean("active") && inactive.getInt("remainingSeconds") == 0, "countdown off: $inactive")
    check(host.lastNotificationActive == false && host.lastNotificationRemaining == 0 && host.lastNotificationLabel == "", "countdown off args")
    assertError(
        router.dispatch("plugin:anchor-android|updateCountdownNotification", payload("active" to true, "remainingSeconds" to -1)),
        "invalid_argument", "countdown negative",
    )
    assertError(
        router.dispatch("plugin:anchor-android|updateCountdownNotification", "{}"),
        "invalid_argument", "countdown missing active",
    )
    host.vpnActive = true
    val vpnOn = JSONObject(router.dispatch("plugin:anchor-android|getSystemVpnStatus", "{}"))
    check(vpnOn.getBoolean("active") && vpnOn.getString("transport") == "tun_vpn", "vpn on: $vpnOn")
    check(vpnOn.getString("source") == "android_connectivity_manager", "vpn source")
    host.vpnActive = false
    val vpnOff = JSONObject(router.dispatch("plugin:anchor-android|getSystemVpnStatus", null))
    check(!vpnOff.getBoolean("active") && vpnOff.getString("transport") == "none", "vpn off: $vpnOff")
    pass("updateCountdownNotification+getSystemVpnStatus")
}

private fun testQrScanner() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    host.qrResult = mapOf(
        "kind" to "otpauth", "type" to "totp", "label" to "GitHub",
        "algorithm" to "SHA1", "digits" to 6, "secret" to "JBSWY3DPEHPK3PXP", "period" to 30,
    )
    val otp = JSONObject(router.dispatch(
        "plugin:anchor-android|openQrScanner",
        payload("rawPayload" to "  otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP  "),
    ))
    check(otp.getString("kind") == "otpauth" && otp.getString("type") == "totp", "qr otpauth: $otp")
    check(otp.getString("secret") == "JBSWY3DPEHPK3PXP" && otp.getInt("digits") == 6, "qr fields")
    check(host.lastQrPayload == "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP", "qr trimmed payload")
    host.qrResult = mapOf("kind" to "wifi", "ssid" to "Home", "security" to "WPA", "hidden" to false)
    val wifi = JSONObject(router.dispatch(
        "plugin:anchor-android|openQrScanner", payload("rawPayload" to "WIFI:S:Home;T:WPA;P:secret;;"),
    ))
    check(wifi.getString("kind") == "wifi" && wifi.getString("ssid") == "Home", "qr wifi: $wifi")
    assertError(router.dispatch("plugin:anchor-android|openQrScanner", "{}"), "invalid_argument", "qr missing payload")
    assertError(
        router.dispatch("plugin:anchor-android|openQrScanner", payload("rawPayload" to "  ")),
        "invalid_argument", "qr blank payload",
    )
    host.qrFailure = "Unsupported QR payload scheme"
    val rejected = router.dispatch("plugin:anchor-android|openQrScanner", payload("rawPayload" to "https://evil.test"))
    assertError(rejected, "invalid_argument", "qr unsupported scheme")
    check(JSONObject(rejected).getString("message").contains("Unsupported"), "qr error message")
    pass("openQrScanner")
}

private fun testShamirSplit() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val secretText = "correct horse battery staple"
    host.splitResponse = splitResponseJson(2, 3, "vault")
    val split = JSONObject(router.dispatch(
        "plugin:anchor-android|shamirSplit",
        payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3, "vaultPrefix" to "vault"),
    ))
    val shares = split.getJSONArray("shares")
    check(shares.length() == 3, "split share count: $split")
    check(shares.getJSONObject(0).getString("paper_card").contains("SHAMIR SHARE CARD"), "split share card")
    check(shares.getJSONObject(0).getInt("threshold") == 2 && shares.getJSONObject(0).getInt("total_shares") == 3, "split meta")
    check(host.lastSplitSecretPreview == secretText, "split secret bytes")
    check(host.lastSplitThreshold == 2 && host.lastSplitTotal == 3 && host.lastSplitPrefix == "vault", "split args")
    check(isZeroed(host.lastSplitSecret), "split secret wiped")
    router.dispatch(
        "plugin:anchor-android|shamirSplit",
        payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3, "vaultIdPrefix" to "team"),
    )
    check(host.lastSplitPrefix == "team", "split vaultIdPrefix alias")
    router.dispatch(
        "plugin:anchor-android|shamirSplit",
        payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3),
    )
    check(host.lastSplitPrefix == "vault", "split default prefix")
    for ((label, badPayload) in listOf(
        "split threshold 1" to payload("secretB64" to b64(secretText), "threshold" to 1, "totalShares" to 3),
        "split threshold gt total" to payload("secretB64" to b64(secretText), "threshold" to 3, "totalShares" to 2),
        "split total 17" to payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 17),
        "split missing secret" to payload("threshold" to 2, "totalShares" to 3),
        "split blank secret" to payload("secretB64" to " ", "threshold" to 2, "totalShares" to 3),
        "split bad base64" to payload("secretB64" to "TOPSECRET%%", "threshold" to 2, "totalShares" to 3),
        "split secret too large" to payload(
            "secretB64" to b64(ByteArray(4097) { 1 }), "threshold" to 2, "totalShares" to 3,
        ),
        "split prefix too long" to payload(
            "secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3, "vaultPrefix" to "p".repeat(65),
        ),
    )) {
        assertError(router.dispatch("plugin:anchor-android|shamirSplit", badPayload), "invalid_argument", label)
    }
    val leaked = router.dispatch(
        "plugin:anchor-android|shamirSplit",
        payload("secretB64" to "TOPSECRET%%", "threshold" to 2, "totalShares" to 3),
    )
    check(!leaked.contains("TOPSECRET"), "split error must not echo secret")
    host.splitResponse = "{\"shares\":[]}"
    assertError(
        router.dispatch("plugin:anchor-android|shamirSplit", payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3)),
        "command_failed", "split share count mismatch",
    )
    host.splitResponse = "not-json"
    assertError(
        router.dispatch("plugin:anchor-android|shamirSplit", payload("secretB64" to b64(secretText), "threshold" to 2, "totalShares" to 3)),
        "command_failed", "split malformed host JSON",
    )
    pass("shamirSplit")
}

private fun testShamirRecover() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val card1 = paperCard(2, 3, 1)
    val card2 = paperCard(2, 3, 2)
    val recovered = "recovered-secret".toByteArray(Charsets.UTF_8)
    host.recoverResponse = recovered
    val sharesArray = JSONArray().put("  $card1  ").put(card2)
    val res = JSONObject(router.dispatch(
        "plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", sharesArray).toString(),
    ))
    check(res.getString("secret_b64") == b64("recovered-secret"), "recover secret_b64: $res")
    check(res.getInt("secret_len") == recovered.size && res.getInt("share_count") == 2, "recover counts")
    check(res.getInt("threshold") == 2 && res.getInt("total_shares") == 3, "recover paper-card meta: $res")
    check(isZeroed(recovered), "recover buffer wiped")
    val hostRequest = JSONObject(host.lastRecoverRequest ?: "{}")
    val wrapped = hostRequest.getJSONArray("shares_b64")
    check(wrapped.length() == 2 && wrapped.getString(0) == card1.trim() && wrapped.getString(1) == card2.trim(), "recover request wrapper")
    val binaryShare = ByteArray(12).apply {
        this[0] = 'A'.code.toByte(); this[1] = 'V'.code.toByte()
        this[2] = 'S'.code.toByte(); this[3] = 'H'.code.toByte()
        this[4] = 1; this[5] = 3; this[6] = 5; this[7] = 1
    }
    host.recoverResponse = "binary-share-secret".toByteArray(Charsets.UTF_8)
    val binaryRes = JSONObject(router.dispatch(
        "plugin:anchor-android|shamirRecover",
        JSONObject().put("sharesB64", JSONArray().put(b64(binaryShare))).toString(),
    ))
    check(binaryRes.getInt("threshold") == 3 && binaryRes.getInt("total_shares") == 5, "recover binary meta: $binaryRes")
    assertError(router.dispatch("plugin:anchor-android|shamirRecover", "{}"), "invalid_argument", "recover missing shares")
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", payload("sharesB64" to "not-array")),
        "invalid_argument", "recover non-array",
    )
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", JSONArray()).toString()),
        "invalid_argument", "recover empty array",
    )
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", JSONArray().put("  ")).toString()),
        "invalid_argument", "recover blank entry",
    )
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", JSONArray().put(1)).toString()),
        "invalid_argument", "recover non-string entry",
    )
    val tooMany = JSONArray()
    for (i in 1..17) tooMany.put(card1)
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", tooMany).toString()),
        "invalid_argument", "recover too many shares",
    )
    host.recoverResponse = ByteArray(0)
    assertError(
        router.dispatch("plugin:anchor-android|shamirRecover", JSONObject().put("sharesB64", JSONArray().put(card1)).toString()),
        "command_failed", "recover empty host output",
    )
    pass("shamirRecover")
}

private fun testDecodeSdJwt() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    val sample = sdJwtResponseJson()
    host.sdJwtResponse = sample
    val raw = router.dispatch("plugin:anchor-android|decodeSdJwt", payload("token" to "  eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig~disc~  "))
    check(raw == sample, "sdjwt passthrough must preserve host JSON")
    check(host.lastSdJwtToken == "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig~disc~", "sdjwt trimmed token")
    val res = JSONObject(raw)
    check(res.getJSONObject("issuer_header").getString("alg") == "ES256", "sdjwt issuer_header")
    check(res.getJSONObject("issuer_payload").getString("sub") == "user-1", "sdjwt issuer_payload")
    check(res.getJSONArray("disclosures").length() == 1, "sdjwt disclosures")
    check(res.getJSONArray("expected_digests").getString(0) == "digest-1", "sdjwt expected_digests")
    check(res.getJSONArray("unmatched_digests").length() == 0, "sdjwt unmatched_digests")
    check(res.getInt("matched_disclosure_count") == 1 && res.getInt("unmatched_disclosure_count") == 0, "sdjwt counts")
    check(res.getBoolean("all_disclosures_matched") && res.getBoolean("all_digests_matched"), "sdjwt matched flags")
    check(!res.getBoolean("key_binding_present") && res.getString("sd_alg") == "sha-256", "sdjwt binding/sd_alg")
    check(!res.getBoolean("signature_checked"), "sdjwt signature_checked false")
    assertError(router.dispatch("plugin:anchor-android|decodeSdJwt", payload("token" to "")), "invalid_argument", "sdjwt empty token")
    assertError(router.dispatch("plugin:anchor-android|decodeSdJwt", "{}"), "invalid_argument", "sdjwt missing token")
    host.sdJwtResponse = JSONObject().put("disclosures", JSONArray()).put("sd_alg", "sha-256")
        .put("signature_checked", true).toString()
    assertError(
        router.dispatch("plugin:anchor-android|decodeSdJwt", payload("token" to "a.b.c")),
        "command_failed", "sdjwt signature_checked true rejected",
    )
    host.sdJwtResponse = "{bad"
    assertError(
        router.dispatch("plugin:anchor-android|decodeSdJwt", payload("token" to "a.b.c")),
        "command_failed", "sdjwt malformed host JSON",
    )
    pass("decodeSdJwt")
}

private fun testAllCommandsAndFailClosed() {
    val host = FakeHost()
    val router = AnchorAndroidCommandRouter(host)
    host.splitResponse = splitResponseJson(2, 3, "vault")
    host.recoverResponse = "secret".toByteArray(Charsets.UTF_8)
    host.sdJwtResponse = sdJwtResponseJson()
    val commands = listOf(
        "plugin:anchor-android|requestBiometricUnlock" to "{}",
        "plugin:anchor-android|setFlagSecure" to payload("enabled" to true),
        "plugin:anchor-android|writeSensitiveClipboard" to payload("text" to "x"),
        "plugin:anchor-android|wipeSensitiveClipboard" to "{}",
        "plugin:anchor-android|syncAutofillIndex" to payload(
            "vaultId" to "v", "dekB64" to b64(ByteArray(32) { 1 }), "indexBlobB64" to b64("blob"),
        ),
        "plugin:anchor-android|updateCountdownNotification" to payload("active" to true, "remainingSeconds" to 10),
        "plugin:anchor-android|getSystemVpnStatus" to "{}",
        "plugin:anchor-android|openQrScanner" to payload("rawPayload" to "WIFI:S:Home;T:WPA;P:pw;;"),
        "plugin:anchor-android|shamirSplit" to payload("secretB64" to b64("secret"), "threshold" to 2, "totalShares" to 3),
        "plugin:anchor-android|shamirRecover" to JSONObject().put("sharesB64", JSONArray().put(paperCard(2, 3, 1))).toString(),
        "plugin:anchor-android|decodeSdJwt" to payload("token" to "a.b.c"),
    )
    for ((command, body) in commands) {
        val response = JSONObject(router.dispatch(command, body))
        check(response.optString("code") != "unknown_command", "$command must be routed: $response")
    }
    assertError(router.dispatch("plugin:anchor-android|nope", "{}"), "unknown_command", "unknown command")
    assertError(router.dispatch("plugin:other|setFlagSecure", "{}"), "unknown_command", "foreign plugin command")
    assertError(router.dispatch("plugin:anchor-android|setFlagSecure", "{bad"), "invalid_payload", "malformed JSON")
    assertError(router.dispatch("plugin:anchor-android|setFlagSecure", "[1,2]"), "invalid_payload", "non-object JSON")
    pass("all 11 commands routed + fail-closed")
}

private fun testAutofillAdv21SecurityPolicy() {
    val servicePkg = "local.anchorvault.mobile.harness"
    val chromePkg = "com.android.chrome"

    // 1. Plaintext HTTP page -> rejected (INSECURE_SCHEME)
    val httpTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            webDomain = "example.com",
            webScheme = "http",
            children = listOf(
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "u1",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                    isFocused = true,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "p1",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.PASSWORD,
                ),
            ),
        ),
    )
    val resHttp = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, httpTree)
    check(!resHttp.allowed && resHttp.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.INSECURE_SCHEME, "http must be rejected: $resHttp")

    // 2. Trusted browser HTTPS main frame + cross-origin HTTPS ad iframe -> only main-frame ids kept
    val iframeTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            webDomain = "example.com",
            webScheme = "https",
            children = listOf(
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "main_user",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                    isFocused = true,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "main_pass",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.PASSWORD,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    webDomain = "ads." + "example.org",
                    webScheme = "https",
                    children = listOf(
                        AnchorAutofillSecurityPolicy.AutofillTreeNode(
                            id = "iframe_trap_user",
                            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                        ),
                        AnchorAutofillSecurityPolicy.AutofillTreeNode(
                            id = "iframe_trap_pass",
                            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.PASSWORD,
                        ),
                    ),
                ),
            ),
        ),
    )
    val resIframe = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, iframeTree)
    check(
        resIframe.allowed &&
            resIframe.targetDomain == "example.com" &&
            resIframe.eligibleIds == listOf("main_user", "main_pass"),
        "cross-origin iframe fields must be stripped: $resIframe",
    )

    // 3a. Focus inside cross-origin iframe -> fail-closed whole tree
    val crossFocusTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            webDomain = "example.com",
            webScheme = "https",
            children = listOf(
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "main_user",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    webDomain = "ads." + "example.org",
                    webScheme = "https",
                    children = listOf(
                        AnchorAutofillSecurityPolicy.AutofillTreeNode(
                            id = "iframe_focused",
                            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                            isFocused = true,
                        ),
                    ),
                ),
            ),
        ),
    )
    val resCrossFocus = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, crossFocusTree)
    check(!resCrossFocus.allowed && resCrossFocus.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.CROSS_ORIGIN_CONFLICT, "cross-origin focus must reject: $resCrossFocus")

    // 3b. Mixed HTTP iframe inside HTTPS parent -> fail-closed whole tree (never inherit https)
    val mixedHttpTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            webDomain = "example.com",
            webScheme = "https",
            children = listOf(
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "main_user",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                    isFocused = true,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    webDomain = "legacy." + "example.org",
                    webScheme = "http",
                    children = listOf(
                        AnchorAutofillSecurityPolicy.AutofillTreeNode(
                            id = "legacy_input",
                            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.OTHER,
                        ),
                    ),
                ),
            ),
        ),
    )
    val resMixedHttp = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, mixedHttpTree)
    check(!resMixedHttp.allowed && resMixedHttp.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.INSECURE_SCHEME, "mixed http node must fail-closed: $resMixedHttp")

    // 4. Untrusted third-party WebView forging webDomain -> rejected (UNTRUSTED_HOST)
    val forgedTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            id = "forged_user",
            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
            webDomain = "bank." + "example.com",
            webScheme = "https",
            isFocused = true,
        ),
    )
    val resUntrusted = AnchorAutofillSecurityPolicy.evaluate(servicePkg, "com.untrusted.webviewapp", forgedTree)
    check(!resUntrusted.allowed && resUntrusted.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.UNTRUSTED_HOST, "untrusted WebView host must reject: $resUntrusted")

    // 5. Same-package harness with explicit https -> allowed; missing scheme -> rejected
    val harnessHttpsTree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            children = listOf(
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "h_user",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                    webDomain = "example.com",
                    webScheme = "https",
                    isFocused = true,
                ),
                AnchorAutofillSecurityPolicy.AutofillTreeNode(
                    id = "h_pass",
                    fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.PASSWORD,
                    webDomain = "example.com",
                    webScheme = "https",
                ),
            ),
        ),
    )
    val resHarnessOk = AnchorAutofillSecurityPolicy.evaluate(servicePkg, servicePkg, harnessHttpsTree)
    check(
        resHarnessOk.allowed &&
            resHarnessOk.targetDomain == "example.com" &&
            resHarnessOk.eligibleIds == listOf("h_user", "h_pass"),
        "same-package https harness must pass: $resHarnessOk",
    )
    val harnessNoScheme = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            id = "h_user",
            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
            webDomain = "example.com",
            webScheme = null,
            isFocused = true,
        ),
    )
    val resHarnessNoScheme = AnchorAutofillSecurityPolicy.evaluate(servicePkg, servicePkg, harnessNoScheme)
    check(!resHarnessNoScheme.allowed && resHarnessNoScheme.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.INSECURE_SCHEME, "harness without https scheme must reject: $resHarnessNoScheme")

    // 6. Malformed / empty / overlong (>512 chars) domains -> rejected
    val overlong = "a".repeat(505) + ".example.com"
    val doubleDot = "bad" + ".." + "example.com"
    val badSpace = "bad host" + ".example.com"
    for (badDomain in listOf("", "   ", "notadomain", doubleDot, badSpace, overlong)) {
        val badTree = listOf(
            AnchorAutofillSecurityPolicy.AutofillTreeNode(
                id = "bad_u",
                fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
                webDomain = badDomain,
                webScheme = "https",
                isFocused = true,
            ),
        )
        val resBad = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, badTree)
        check(!resBad.allowed && resBad.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.MALFORMED_DOMAIN, "malformed domain '$badDomain' must reject: $resBad")
    }
    pass("ADV-21 AnchorAutofillSecurityPolicy matrix (6 scenarios)")
}

private fun testAutofillN1TwoStepPlannerAndNullSchemeFailClosed() {
    val servicePkg = "local.anchorvault.mobile.harness"
    val chromePkg = "com.android.chrome"

    // 1. Trusted browser with webScheme == null -> fail-closed INSECURE_SCHEME (never assume https)
    val nullSchemeChrome = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            id = "u1",
            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
            webDomain = "accounts.example.com",
            webScheme = null,
            isFocused = true,
        ),
    )
    val resNullScheme = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, nullSchemeChrome)
    check(
        !resNullScheme.allowed && resNullScheme.rejectReason == AnchorAutofillSecurityPolicy.RejectReason.INSECURE_SCHEME,
        "trusted browser with null webScheme must reject fail-closed: $resNullScheme",
    )

    // 2. Two-step login step 1 (single USERNAME field): MUST fill username ONLY, NEVER password
    val step1Tree = listOf(
        AnchorAutofillSecurityPolicy.AutofillTreeNode(
            id = "email_step1",
            fieldKind = AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME,
            webDomain = "accounts.example.com",
            webScheme = "https",
            isFocused = true,
        ),
    )
    val resStep1 = AnchorAutofillSecurityPolicy.evaluate(servicePkg, chromePkg, step1Tree)
    check(resStep1.allowed && resStep1.eligibleFields.size == 1, "step1 evaluation must pass: $resStep1")
    check(resStep1.eligibleFields[0].kind == AnchorAutofillSecurityPolicy.AutofillFieldKind.USERNAME, "step1 kind must be USERNAME")

    val step1Targets = AnchorAutofillFillPlanner.zipTargets(
        resStep1.eligibleFields.map { it.id },
        resStep1.eligibleFields.map { it.kind.name },
    )
    check(step1Targets != null && step1Targets.size == 1, "zipTargets step1 must succeed")
    val step1Plan = AnchorAutofillFillPlanner.planAssignments(step1Targets!!, "alice@example.com", "SuperSecret!99")
    check(
        step1Plan.size == 1 &&
            step1Plan[0].id == "email_step1" &&
            step1Plan[0].value == "alice@example.com",
        "two-step username page must NEVER leak password: $step1Plan",
    )

    // 2b. Single USERNAME field when username is blank & password is non-empty -> empty plan (fail-closed)
    val blankUserPlan = AnchorAutofillFillPlanner.planAssignments(step1Targets, "", "SuperSecret!99")
    check(blankUserPlan.isEmpty(), "blank username on USERNAME field must NOT fall back to password: $blankUserPlan")

    // 3. Two-step login step 2 (single PASSWORD field): fills password ONLY
    val step2Targets = AnchorAutofillFillPlanner.zipTargets(listOf("pwd_step2"), listOf("PASSWORD"))!!
    val step2Plan = AnchorAutofillFillPlanner.planAssignments(step2Targets, "alice@example.com", "SuperSecret!99")
    check(
        step2Plan.size == 1 &&
            step2Plan[0].id == "pwd_step2" &&
            step2Plan[0].value == "SuperSecret!99",
        "step2 password page must fill password: $step2Plan",
    )

    // 4. Reversed order [PASSWORD, USERNAME] + OTHER field: matches strictly by kind, skips OTHER
    val mixedTargets = AnchorAutofillFillPlanner.zipTargets(
        listOf("f_pwd", "f_other", "f_user"),
        listOf("PASSWORD", "OTHER", "USERNAME"),
    )!!
    val mixedPlan = AnchorAutofillFillPlanner.planAssignments(mixedTargets, "alice@example.com", "SuperSecret!99")
    check(
        mixedPlan.size == 2 &&
            mixedPlan.any { it.id == "f_pwd" && it.value == "SuperSecret!99" } &&
            mixedPlan.any { it.id == "f_user" && it.value == "alice@example.com" } &&
            mixedPlan.none { it.id == "f_other" },
        "semantic kind matching must ignore position and skip OTHER: $mixedPlan",
    )

    // 5. zipTargets fail-closed on missing / mismatched / unknown / oversized kinds
    check(AnchorAutofillFillPlanner.zipTargets(listOf("a"), null) == null, "null kinds must fail closed")
    check(AnchorAutofillFillPlanner.zipTargets(listOf("a", "b"), listOf("USERNAME")) == null, "size mismatch must fail closed")
    check(AnchorAutofillFillPlanner.zipTargets(listOf("a"), listOf("BOGUS")) == null, "unknown kind must fail closed")
    val tooManyIds = (1..33).map { "id_$it" }
    val tooManyKinds = (1..33).map { "USERNAME" }
    check(AnchorAutofillFillPlanner.zipTargets(tooManyIds, tooManyKinds) == null, ">32 targets must fail closed")

    pass("N1 AnchorAutofillFillPlanner two-step & null webScheme fail-closed")
}

private fun locateAndroidNativeSource(relative: String): File {
    var dir: File? = File("").absoluteFile
    while (dir != null) {
        val direct = File(dir, relative)
        if (direct.isFile) return direct
        val nested = File(dir, "apps/mobile/android-native/$relative")
        if (nested.isFile) return nested
        dir = dir.parentFile
    }
    throw AssertionError("FillUi regression: cannot locate $relative from ${File("").absolutePath}")
}

private fun testFillUiNoTwoLineListItemRemoteViews() {
    for (name in listOf("AnchorAutofillService.kt", "AnchorAutofillUnlockActivity.kt")) {
        val source = locateAndroidNativeSource("src/main/kotlin/local/anchorvault/mobile/$name").readText()
        check(!source.contains("simple_list_item_2"), "$name must not use simple_list_item_2 (TwoLineListItem is not FillUi-inflatable)")
        check(!source.contains("TwoLineListItem"), "$name comment/code must not reference TwoLineListItem layout")
        check(source.contains("simple_list_item_1"), "$name must use simple_list_item_1 for RemoteViews presentation")
        check(!source.contains("android.R.id.text2"), "$name must not write android.R.id.text2 (absent in simple_list_item_1)")
    }
    pass("FillUi regression: RemoteViews sources free of simple_list_item_2/TwoLineListItem")
}

fun main() {
    testBiometric()
    testFlagSecure()
    testClipboard()
    testSyncAutofillIndex()
    testCountdownAndVpn()
    testQrScanner()
    testShamirSplit()
    testShamirRecover()
    testDecodeSdJwt()
    testAllCommandsAndFailClosed()
    testAutofillAdv21SecurityPolicy()
    testAutofillN1TwoStepPlannerAndNullSchemeFailClosed()
    testFillUiNoTwoLineListItemRemoteViews()
    println("ALL_ROUTER_CONTRACT_TESTS_PASSED cases=$passedCases")
}
