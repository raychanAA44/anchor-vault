package local.anchorvault.mobile

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import java.util.Arrays
import java.util.Locale

/**
 * Android 16 (API 36) Kotlin native bridge shell aligned with
 * `apps/mobile/docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` and `KOTLIN_PLUGIN_METHODS`.
 *
 * The Tauri 2.0 Android plugin wrapper binds these methods to the
 * `plugin:anchor-android|*` command identifiers; this class stays free of Tauri
 * annotations so it can be unit-reviewed and wired without extra dependencies.
 */
class AnchorAndroidPlugin(private val activity: Activity) : AnchorAndroidCommandHost {
    companion object {
        const val CMD_REQUEST_BIOMETRIC_UNLOCK = "plugin:anchor-android|requestBiometricUnlock"
        const val CMD_SET_FLAG_SECURE = "plugin:anchor-android|setFlagSecure"
        const val CMD_WRITE_SENSITIVE_CLIPBOARD = "plugin:anchor-android|writeSensitiveClipboard"
        const val CMD_WIPE_SENSITIVE_CLIPBOARD = "plugin:anchor-android|wipeSensitiveClipboard"
        const val CMD_SYNC_AUTOFILL_INDEX = "plugin:anchor-android|syncAutofillIndex"
        const val CMD_UPDATE_COUNTDOWN_NOTIFICATION = "plugin:anchor-android|updateCountdownNotification"
        const val CMD_GET_SYSTEM_VPN_STATUS = "plugin:anchor-android|getSystemVpnStatus"
        const val CMD_OPEN_QR_SCANNER = "plugin:anchor-android|openQrScanner"

        private const val CHANNEL_ID = "anchor_countdown"
        private const val NOTIFICATION_ID = 0x4156
        private const val MAX_COUNTDOWN_SECONDS = 86_400
        private const val MAX_QR_PAYLOAD_CHARS = 8_192
    }
    private val strongBox = AnchorStrongBoxKeystore(activity.applicationContext)
    private val commandRouter = AnchorAndroidCommandRouter(this)
    /** JSON contract dispatch for all 11 `plugin:anchor-android|*` commands (see [AnchorAndroidCommandRouter]). */
    fun dispatchCommand(command: String, payloadJson: String?): String =
        commandRouter.dispatch(command, payloadJson)
    /** Callback-based variant for async commands such as `requestBiometricUnlock`. */
    fun dispatchCommandAsync(command: String, payloadJson: String?, onResult: (String) -> Unit) =
        commandRouter.dispatchAsync(command, payloadJson, onResult)
    /**
     * Requires Class 3 strong biometrics (`BIOMETRIC_STRONG`); weak/device-credential
     * authenticators are excluded from the prompt. Never falls back silently.
     */
    override fun requestBiometricUnlock(onResult: (Map<String, Any?>) -> Unit) {
        activity.runOnUiThread {
            val manager = activity.getSystemService(BiometricManager::class.java)
            if (manager == null ||
                manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
                BiometricManager.BIOMETRIC_SUCCESS
            ) {
                onResult(
                    mapOf(
                        "ok" to false,
                        "mode" to "android_biometric_prompt",
                        "reason" to "biometric_strong_unavailable",
                    )
                )
                return@runOnUiThread
            }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (result.authenticationType ==
                        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                    ) {
                        onResult(
                            mapOf(
                                "ok" to true,
                                "mode" to "android_biometric_prompt",
                            )
                        )
                    } else {
                        onResult(
                            mapOf(
                                "ok" to false,
                                "mode" to "android_biometric_prompt",
                                "reason" to "biometric_not_strong",
                            )
                        )
                    }
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onResult(
                        mapOf(
                            "ok" to false,
                            "mode" to "android_biometric_prompt",
                            "reason" to "biometric_error_$errorCode",
                        )
                    )
                }
                override fun onAuthenticationFailed() {
                    // Transient mismatch: keep the prompt open and wait for terminal callback.
                }
            }
            val executor = activity.mainExecutor
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle("Anchor Vault")
                .setSubtitle("Strong biometric unlock")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Use master password", executor) { _, _ ->
                    onResult(
                        mapOf(
                            "ok" to false,
                            "mode" to "android_biometric_prompt",
                            "reason" to "user_canceled",
                        )
                    )
                }
                .build()
            prompt.authenticate(android.os.CancellationSignal(), executor, callback)
        }
    }
    /** Toggles `WindowManager.LayoutParams.FLAG_SECURE` on the UI thread. */
    override fun setFlagSecure(enabled: Boolean): Boolean {
        activity.runOnUiThread {
            if (enabled) {
                activity.window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                activity.window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
        return true
    }
    /** Writes a clipboard entry marked `EXTRA_IS_SENSITIVE = true` so previews stay masked. */
    override fun writeSensitiveClipboard(label: String, plainValue: String): Boolean {
        val extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        val clip = ClipData.newPlainText(label, plainValue).apply {
            description.extras = extras
        }
        val clipboard = activity.getSystemService(ClipboardManager::class.java)
        clipboard.setPrimaryClip(clip)
        return true
    }
    /** Physically clears the primary clip and cancels any pending countdown notification. */
    override fun wipeSensitiveClipboard(reason: String): Boolean {
        val clipboard = activity.getSystemService(ClipboardManager::class.java)
        clipboard.clearPrimaryClip()
        updateCountdownNotification(active = false, remainingSec = 0, label = "")
        return true
    }
    /** Preserves the original no-arg call shape for existing Kotlin callers. */
    fun wipeSensitiveClipboard(): Boolean = wipeSensitiveClipboard("lock_or_mask")
    /**
     * Derives the 32-byte `autofill_index_key` with the desktop-parity salted HKDF
     * (`HKDF-SHA256(DEK, hkdf_salt, "av.v1.autofill")`) and seals both the key and the
     * `autofill_index.enc` blob with AndroidKeyStore into `noBackupFilesDir`.
     */
    override fun syncAutofillIndex(
        dek: ByteArray,
        hkdfSalt: ByteArray?,
        vaultId: String,
        autofillIndexEnc: ByteArray,
    ): Map<String, Any> {
        val workDek = dek.copyOf()
        val workSalt = hkdfSalt?.copyOf()
        var indexKey: ByteArray? = null
        return try {
            require(workDek.size == 32) { "DEK must be 32 bytes" }
            val activeSalt = workSalt?.takeIf { it.isNotEmpty() }
            if (activeSalt != null) {
                require(activeSalt.size == 16) { "hkdf_salt must be 16 bytes" }
            }
            require(vaultId.isNotBlank()) { "vault_id must not be blank" }
            require(
                autofillIndexEnc.isNotEmpty() &&
                    autofillIndexEnc.size <= AnchorStrongBoxKeystore.MAX_AUTOFILL_INDEX_BYTES
            ) {
                "autofill_index.enc must be within 1..10 MiB"
            }
            val derived = if (activeSalt != null) {
                AnchorNativeCrypto.deriveAutofillIndexKeySalted(workDek, activeSalt)
            } else {
                AnchorNativeCrypto.deriveAutofillIndexKey(workDek)
            }
            indexKey = derived
            strongBox.storeVaultId(vaultId)
            strongBox.storeAutofillIndexKey(derived)
            strongBox.storeAutofillIndexBlob(autofillIndexEnc)
            mapOf(
                "ok" to true,
                "keyDerivation" to if (activeSalt != null) {
                    "HKDF-SHA256(DEK, hkdf_salt, 'av.v1.autofill')"
                } else {
                    "HKDF-SHA256(DEK, 'av.v1.autofill')"
                },
                "keystoreBackend" to strongBox.backendIdentifier(),
                "keyBytes" to 32,
                "blobBytes" to autofillIndexEnc.size,
                "maxExtensionMemoryMb" to 10,
                "ffiVersion" to AnchorNativeCrypto.ffiVersion(),
            )
        } finally {
            Arrays.fill(workDek, 0.toByte())
            if (workSalt != null) {
                Arrays.fill(workSalt, 0.toByte())
            }
            indexKey?.let { Arrays.fill(it, 0.toByte()) }
        }
    }
    /**
     * Android 16 (API 36) progress-centric notification for clipboard leases / OTP countdowns.
     * Cancels immediately when inactive or elapsed.
     */
    override fun updateCountdownNotification(active: Boolean, remainingSec: Int, label: String): Boolean {
        val manager = activity.getSystemService(NotificationManager::class.java)
        if (!active || remainingSec <= 0) {
            manager.cancel(NOTIFICATION_ID)
            return true
        }
        ensureCountdownChannel(manager)
        val bounded = remainingSec.coerceAtMost(MAX_COUNTDOWN_SECONDS)
        val builder = Notification.Builder(activity, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Anchor Vault")
            .setContentText(label.ifBlank { "Sensitive clipboard lease" })
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_PROGRESS)
            .setVisibility(Notification.VISIBILITY_SECRET)
        if (Build.VERSION.SDK_INT >= 36) {
            val progressStyle = Notification.ProgressStyle()
                .setStyledByProgress(true)
                .setProgress(bounded)
                .setProgressSegments(
                    listOf(
                        Notification.ProgressStyle.Segment(bounded).setColor(0xFF2563EB.toInt())
                    )
                )
            builder.setStyle(progressStyle)
        }
        manager.notify(NOTIFICATION_ID, builder.build())
        return true
    }
    /** Reports global VPN transport state via `ConnectivityManager` (`TRANSPORT_VPN`). */
    override fun getSystemVpnStatus(): Map<String, Any> {
        val manager = activity.getSystemService(ConnectivityManager::class.java)
        val active = isVpnActive(manager)
        return mapOf(
            "active" to active,
            "transport" to if (active) "tun_vpn" else "none",
            "source" to "android_connectivity_manager",
        )
    }
    /**
     * Parses a QR payload produced by the in-process CameraX analyser. Only `otpauth://`
     * and `WIFI:` are accepted; nothing is written to MediaStore/Gallery or the network.
     * Host camera wiring supplies [rawPayload]; this method performs the local-only parse.
     */
    override fun openQrScanner(rawPayload: String): Map<String, Any> {
        require(rawPayload.length in 1..MAX_QR_PAYLOAD_CHARS) { "QR payload length out of bounds" }
        val trimmed = rawPayload.trim()
        return when {
            trimmed.startsWith("otpauth://", ignoreCase = true) -> parseOtpAuth(trimmed)
            trimmed.startsWith("WIFI:", ignoreCase = true) -> parseWifi(trimmed)
            else -> throw IllegalArgumentException("Unsupported QR payload scheme")
        }
    }
    /** Frontend bridge exposure: Shamir split through the C-ABI v2 FFI. */
    override fun shamirSplit(secret: ByteArray, thresholdM: Int, totalSharesN: Int, vaultIdPrefix: String): String =
        AnchorNativeCrypto.shamirSplitJson(secret, thresholdM, totalSharesN, vaultIdPrefix)
    /** Frontend bridge exposure: Shamir recover; callers must wipe the returned secret. */
    override fun shamirRecover(sharesJson: String): ByteArray =
        AnchorNativeCrypto.shamirRecoverJson(sharesJson)
    /** Frontend bridge exposure: read-only SD-JWT disclosure decode (never checks signatures). */
    override fun decodeSdJwt(sdJwt: String): String =
        AnchorNativeCrypto.privacyDecodeSdJwtJson(sdJwt)
    @Suppress("DEPRECATION") // allNetworks fallback keeps VPN detection when activeNetwork is the underlying transport
    private fun isVpnActive(manager: ConnectivityManager): Boolean {
        val activeNetwork = manager.activeNetwork
        if (activeNetwork != null) {
            val capabilities = manager.getNetworkCapabilities(activeNetwork)
            if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                return true
            }
        }
        return manager.allNetworks.any { network ->
            manager.getNetworkCapabilities(network)
                ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }
    private fun ensureCountdownChannel(manager: NotificationManager) {
        if (manager.getNotificationChannel(CHANNEL_ID) != null) {
            return
        }
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Anchor countdown",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            setShowBadge(false)
            enableVibration(false)
        }
        manager.createNotificationChannel(channel)
    }
    private fun parseOtpAuth(raw: String): Map<String, Any> {
        val uri = Uri.parse(raw)
        val host = uri.host?.lowercase(Locale.US)
        val otpType = host?.takeIf { it == "totp" || it == "hotp" }
            ?: throw IllegalArgumentException("Unsupported OTP type")
        val secret = uri.getQueryParameter("secret")
            ?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("OTP secret missing")
        val label = uri.path?.trimStart('/').orEmpty()
        val algorithm = (uri.getQueryParameter("algorithm") ?: "SHA1").uppercase(Locale.US)
        require(algorithm == "SHA1" || algorithm == "SHA256" || algorithm == "SHA512") {
            "Unsupported OTP algorithm"
        }
        val digits = (uri.getQueryParameter("digits") ?: "6").toIntOrNull()
            ?: throw IllegalArgumentException("Unsupported OTP digits")
        require(digits in 6..8) { "Unsupported OTP digits" }
        val result = mutableMapOf<String, Any>(
            "kind" to "otpauth",
            "type" to otpType,
            "label" to label,
            "algorithm" to algorithm,
            "digits" to digits,
            "secret" to secret,
        )
        uri.getQueryParameter("issuer")?.takeIf { it.isNotEmpty() }?.let { result["issuer"] = it }
        if (otpType == "totp") {
            val period = (uri.getQueryParameter("period") ?: "30").toIntOrNull()
                ?: throw IllegalArgumentException("Unsupported TOTP period")
            require(period in 1..300) { "Unsupported TOTP period" }
            result["period"] = period
        } else {
            val counter = uri.getQueryParameter("counter")?.toLongOrNull() ?: 0L
            require(counter >= 0L) { "Unsupported HOTP counter" }
            result["counter"] = counter
        }
        return result
    }
    private fun parseWifi(raw: String): Map<String, Any> {
        val body = raw.substring("WIFI:".length)
        val fields = mutableMapOf<Char, String>()
        var index = 0
        while (index < body.length) {
            if (body[index] == ';') {
                index++
                continue
            }
            if (index + 1 >= body.length || body[index + 1] != ':') {
                throw IllegalArgumentException("Malformed WIFI QR field")
            }
            val key = body[index].uppercaseChar()
            index += 2
            val value = StringBuilder()
            var terminated = false
            while (index < body.length) {
                val ch = body[index]
                if (ch == '\\' && index + 1 < body.length) {
                    value.append(body[index + 1])
                    index += 2
                    continue
                }
                if (ch == ';') {
                    index++
                    terminated = true
                    break
                }
                value.append(ch)
                index++
            }
            if (!terminated) {
                throw IllegalArgumentException("Unterminated WIFI QR field")
            }
            fields[key] = value.toString()
        }
        val ssid = fields['S']?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("WIFI SSID missing")
        val security = fields['T']?.uppercase(Locale.US)?.takeIf { it.isNotEmpty() } ?: "NOPASS"
        require(security == "WPA" || security == "WEP" || security == "NOPASS" || security == "SAE") {
            "Unsupported WIFI security"
        }
        val hidden = (fields['H'] ?: "false").equals("true", ignoreCase = true)
        val result = mutableMapOf<String, Any>(
            "kind" to "wifi",
            "ssid" to ssid,
            "security" to security,
            "hidden" to hidden,
        )
        fields['P']?.takeIf { it.isNotEmpty() }?.let { result["password"] = it }
        return result
    }
}
