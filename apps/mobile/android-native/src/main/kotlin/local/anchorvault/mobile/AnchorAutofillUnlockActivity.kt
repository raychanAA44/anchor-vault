package local.anchorvault.mobile

import android.app.Activity
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONArray
import org.json.JSONObject
import java.util.Arrays
import java.util.Locale

/**
 * `local.anchorvault.mobile.action.AUTOFILL_UNLOCK` handshake Activity.
 *
 * Registered with `android:exported="false"`; launched only from the
 * authentication PendingIntent created by [AnchorAutofillService]. Requires
 * Class 3 `BIOMETRIC_STRONG`, unseals the autofill index only after auth
 * succeeds, and returns exactly one Dataset for the requested `entity_id`
 * through `AutofillManager.EXTRA_AUTHENTICATION_RESULT`. Every failure path
 * returns `RESULT_CANCELED`; all sensitive byte buffers are wiped in `finally`.
 */
class AnchorAutofillUnlockActivity : Activity() {
    companion object {
        private const val MAX_ENTITY_ID_CHARS = 256
        private const val MAX_DOMAIN_CHARS = 512
        private const val MAX_AUTOFILL_IDS = 32
    }

    private var pendingEntityId: String? = null
    private var pendingDomain: String? = null
    private var pendingAutofillIds: ArrayList<AutofillId>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Must be the very first statement: block screenshots, screen recording and recents thumbnails.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        handleLaunchIntent(intent)
    }

    override fun onDestroy() {
        clearPendingState()
        super.onDestroy()
    }

    private fun handleLaunchIntent(launchIntent: Intent?) {
        if (launchIntent == null || launchIntent.action != AnchorAutofillService.AUTH_HANDOFF_ACTION) {
            cancelAndFinish()
            return
        }
        val entityId = launchIntent.getStringExtra(AnchorAutofillService.EXTRA_ENTITY_ID)?.trim()
        val domain = launchIntent.getStringExtra(AnchorAutofillService.EXTRA_DOMAIN)
            ?.trim()?.lowercase(Locale.US)
        val autofillIds = readAutofillIds(launchIntent)
        if (entityId.isNullOrEmpty() || domain.isNullOrEmpty() || autofillIds.isNullOrEmpty()) {
            cancelAndFinish()
            return
        }
        if (entityId.length > MAX_ENTITY_ID_CHARS || domain.length > MAX_DOMAIN_CHARS ||
            autofillIds.size > MAX_AUTOFILL_IDS
        ) {
            cancelAndFinish()
            return
        }
        pendingEntityId = entityId
        pendingDomain = domain
        pendingAutofillIds = autofillIds
        startStrongBiometricPrompt()
    }

    @Suppress("DEPRECATION")
    private fun readAutofillIds(launchIntent: Intent): ArrayList<AutofillId>? =
        launchIntent.getParcelableArrayListExtra(AnchorAutofillService.EXTRA_AUTOFILL_IDS)

    private fun startStrongBiometricPrompt() {
        val manager = getSystemService(BiometricManager::class.java)
        if (manager == null ||
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            cancelAndFinish()
            return
        }
        val executor = mainExecutor
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (result.authenticationType != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {
                    cancelAndFinish()
                    return
                }
                deliverSingleDataset()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                cancelAndFinish()
            }

            override fun onAuthenticationFailed() {
                // Transient mismatch: keep the prompt open and wait for a terminal callback.
            }
        }
        val prompt = BiometricPrompt.Builder(this)
            .setTitle("Anchor Vault")
            .setSubtitle("Unlock autofill credential")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton("Cancel", executor) { _, _ -> cancelAndFinish() }
            .build()
        prompt.authenticate(CancellationSignal(), executor, callback)
    }

    private fun deliverSingleDataset() {
        val entityId = pendingEntityId
        val domain = pendingDomain
        val autofillIds = pendingAutofillIds
        if (entityId == null || domain == null || autofillIds == null || autofillIds.isEmpty()) {
            cancelAndFinish()
            return
        }
        var key: ByteArray? = null
        var blob: ByteArray? = null
        try {
            val store = AnchorStrongBoxKeystore(applicationContext)
            val vaultId = store.loadVaultId()
            key = store.loadAutofillIndexKey()
            blob = store.loadAutofillIndexBlob()
            val entriesJson = AnchorNativeCrypto.queryDomainJson(blob, vaultId, key, domain)
            val entry = findSingleEntry(entriesJson, entityId) ?: run {
                cancelAndFinish()
                return
            }
            val entryDomain = entry.optString("domain").trim().lowercase(Locale.US)
            if (entryDomain.isNotEmpty() && entryDomain != domain) {
                cancelAndFinish()
                return
            }
            val username = entry.optString("username", "")
            val password = entry.optString("password", "")
            if (username.isEmpty() && password.isEmpty()) {
                cancelAndFinish()
                return
            }
            val dataset = buildSingleDataset(autofillIds, username, password)
            val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
            setResult(RESULT_OK, result)
            clearPendingState()
            finish()
        } catch (error: Exception) {
            cancelAndFinish()
        } finally {
            key?.let { Arrays.fill(it, 0.toByte()) }
            blob?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun findSingleEntry(entriesJson: String, entityId: String): JSONObject? {
        val entries = JSONArray(entriesJson)
        var match: JSONObject? = null
        for (index in 0 until entries.length()) {
            val entry = entries.optJSONObject(index) ?: continue
            if (entry.optString("entity_id") != entityId) {
                continue
            }
            if (match != null) {
                return null // Duplicate entity_id: fail closed instead of guessing.
            }
            match = entry
        }
        return match
    }

    private fun buildSingleDataset(
        autofillIds: ArrayList<AutofillId>,
        username: String,
        password: String,
    ): Dataset {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2)
        presentation.setTextViewText(android.R.id.text1, "Anchor Vault")
        presentation.setTextViewText(android.R.id.text2, pendingDomain ?: "")
        val presentations = Presentations.Builder()
            .setDialogPresentation(presentation)
            .setMenuPresentation(presentation)
            .build()
        val builder = Dataset.Builder(presentations)
        if (autofillIds.size >= 2) {
            if (username.isNotEmpty()) {
                builder.setField(autofillIds[0], fieldForText(username))
            }
            if (password.isNotEmpty()) {
                builder.setField(autofillIds[1], fieldForText(password))
            }
        } else {
            val value = if (password.isNotEmpty()) password else username
            builder.setField(autofillIds[0], fieldForText(value))
        }
        return builder.build()
    }

    private fun fieldForText(value: String): Field =
        Field.Builder().setValue(AutofillValue.forText(value)).build()

    private fun cancelAndFinish() {
        setResult(RESULT_CANCELED)
        clearPendingState()
        finish()
    }

    private fun clearPendingState() {
        pendingEntityId = null
        pendingDomain = null
        pendingAutofillIds = null
    }
}
