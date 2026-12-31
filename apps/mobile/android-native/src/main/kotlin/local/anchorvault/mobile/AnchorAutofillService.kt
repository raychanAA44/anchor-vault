package local.anchorvault.mobile

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import local.anchorvault.mobile.AnchorAutofillSecurityPolicy.AutofillFieldKind
import local.anchorvault.mobile.AnchorAutofillSecurityPolicy.AutofillTreeNode
import org.json.JSONArray
import java.util.Arrays

/**
 * `< 10 MB` zero-Argon2id, zero-SQLite, zero-network AutofillService.
 *
 * Enforces `ADV-21` (`AutoFail` / `AutoSpill`) via [AnchorAutofillSecurityPolicy] before
 * touching StrongBox/FFI: rejects plaintext `http`, untrusted hosts/WebViews, and strips
 * cross-origin iframe fields. Passwords never enter the FillResponse; selecting a
 * suggestion hands off to the biometric flow through [AUTH_HANDOFF_ACTION].
 */
class AnchorAutofillService : AutofillService() {
    companion object {
        private const val TAG = "AV_AUTOFILL"
        const val AUTH_HANDOFF_ACTION = "local.anchorvault.mobile.action.AUTOFILL_UNLOCK"
        const val EXTRA_ENTITY_ID = "local.anchorvault.mobile.extra.ENTITY_ID"
        const val EXTRA_DOMAIN = "local.anchorvault.mobile.extra.DOMAIN"
        const val EXTRA_AUTOFILL_IDS = "local.anchorvault.mobile.extra.AUTOFILL_IDS"
        const val EXTRA_AUTOFILL_KINDS = "local.anchorvault.mobile.extra.AUTOFILL_KINDS"
    }

    private data class Candidate(
        val entityId: String,
        val domain: String,
        val displayName: String,
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val candidates = LinkedHashMap<String, Candidate>()
        val autofillIds = ArrayList<AutofillId>()
        val autofillKinds = ArrayList<String>()
        var key: ByteArray? = null
        var blob: ByteArray? = null
        try {
            val structure = request.fillContexts.lastOrNull()?.structure
            if (structure == null) {
                callback.onSuccess(null)
                return
            }
            val treeRoots = snapshotStructure(structure)
            val evaluation = AnchorAutofillSecurityPolicy.evaluate(
                servicePackageName = applicationContext.packageName,
                clientPackageName = structure.activityComponent?.packageName,
                roots = treeRoots,
            )
            val targetDomain = evaluation.targetDomain
            if (!evaluation.allowed || targetDomain == null || evaluation.eligibleFields.isEmpty()) {
                Log.i(
                    TAG,
                    "FILL_POLICY allowed=false reason=${evaluation.rejectReason} ids=${evaluation.eligibleIds.size} samePkg=${structure.activityComponent?.packageName == applicationContext.packageName}",
                )
                callback.onSuccess(null)
                return
            }
            for (field in evaluation.eligibleFields) {
                autofillIds.add(field.id)
                autofillKinds.add(field.kind.name)
            }
            val store = AnchorStrongBoxKeystore(applicationContext)
            val vaultId = store.loadVaultId()
            val loadedKey = store.loadAutofillIndexKey()
            val loadedBlob = store.loadAutofillIndexBlob()
            key = loadedKey
            blob = loadedBlob
            val json = AnchorNativeCrypto.queryDomainJson(loadedBlob, vaultId, loadedKey, targetDomain)
            collectCandidates(json, candidates)
            Log.i(
                TAG,
                "FILL_POLICY allowed=true ids=${autofillIds.size} candidates=${candidates.size}",
            )
        } catch (error: Exception) {
            Log.w(TAG, "FILL_ERROR type=${error.javaClass.simpleName}")
            callback.onFailure(error.message ?: "autofill_failed")
            return
        } finally {
            key?.let { Arrays.fill(it, 0.toByte()) }
            blob?.let { Arrays.fill(it, 0.toByte()) }
        }

        if (candidates.isEmpty()) {
            callback.onSuccess(null)
            return
        }
        val response = FillResponse.Builder()
        var requestCode = 0
        for (candidate in candidates.values) {
            response.addDataset(buildReadOnlyDataset(candidate, requestCode, autofillIds, autofillKinds))
            requestCode++
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Sensitive credentials are only written by the main vault, never by this service.
        callback.onSuccess()
    }

    private fun snapshotStructure(structure: AssistStructure): List<AutofillTreeNode<AutofillId>> {
        val roots = ArrayList<AutofillTreeNode<AutofillId>>(structure.windowNodeCount)
        for (windowIndex in 0 until structure.windowNodeCount) {
            val rootNode = structure.getWindowNodeAt(windowIndex).rootViewNode
            if (rootNode != null) {
                roots.add(snapshotViewNode(rootNode))
            }
        }
        return roots
    }

    private fun snapshotViewNode(node: AssistStructure.ViewNode): AutofillTreeNode<AutofillId> {
        val autofillId = node.autofillId
        val kind = if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
            val hints = node.autofillHints ?: emptyArray()
            when {
                hints.any { it == View.AUTOFILL_HINT_PASSWORD } -> AutofillFieldKind.PASSWORD
                hints.any { it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS } ->
                    AutofillFieldKind.USERNAME
                else -> AutofillFieldKind.OTHER
            }
        } else {
            null
        }
        val children = if (node.childCount > 0) {
            ArrayList<AutofillTreeNode<AutofillId>>(node.childCount).apply {
                for (index in 0 until node.childCount) {
                    add(snapshotViewNode(node.getChildAt(index)))
                }
            }
        } else {
            emptyList()
        }
        return AutofillTreeNode(
            id = if (kind != null) autofillId else null,
            fieldKind = kind,
            webDomain = node.webDomain,
            webScheme = node.webScheme,
            isFocused = node.isFocused,
            children = children,
        )
    }

    private fun collectCandidates(json: String, out: MutableMap<String, Candidate>) {
        val entries = JSONArray(json)
        for (index in 0 until entries.length()) {
            val entry = entries.optJSONObject(index) ?: continue
            val entityId = entry.optString("entity_id").takeIf { it.isNotBlank() } ?: continue
            if (out.containsKey(entityId)) {
                continue
            }
            val domain = entry.optString("domain")
            val title = entry.optString("title").ifBlank { domain }
            val maskedUser = maskUsername(entry.optString("username"))
            val displayName = if (maskedUser.isEmpty()) title else "$title · $maskedUser"
            out[entityId] = Candidate(entityId, domain, displayName)
        }
    }

    private fun maskUsername(username: String): String {
        if (username.isEmpty()) {
            return ""
        }
        if (username.length <= 2) {
            return "••"
        }
        return username.substring(0, 1) + "•••" + username.substring(username.length - 1)
    }

    private fun buildReadOnlyDataset(
        candidate: Candidate,
        requestCode: Int,
        autofillIds: ArrayList<AutofillId>,
        autofillKinds: ArrayList<String>,
    ): Dataset {
        val context: Context = applicationContext
        // simple_list_item_1 root is a @RemoteView-whitelisted TextView inflatable by system_server FillUi.
        val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_1)
        presentation.setTextViewText(
            android.R.id.text1,
            if (candidate.domain.isBlank()) candidate.displayName else "${candidate.displayName} · ${candidate.domain}",
        )
        val handoff = Intent(context, AnchorAutofillUnlockActivity::class.java)
            .setAction(AUTH_HANDOFF_ACTION)
            .putExtra(EXTRA_ENTITY_ID, candidate.entityId)
            .putExtra(EXTRA_DOMAIN, candidate.domain)
            .putParcelableArrayListExtra(EXTRA_AUTOFILL_IDS, autofillIds)
            .putStringArrayListExtra(EXTRA_AUTOFILL_KINDS, autofillKinds)
        val pendingIntent = PendingIntent.getActivity(
            context,
            requestCode,
            handoff,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val presentations = android.service.autofill.Presentations.Builder()
            .setDialogPresentation(presentation)
            .setMenuPresentation(presentation)
            .build()
        // Bind empty placeholder Fields (null AutofillValue = zero plaintext in FillResponse) so
        // Dataset.Builder.build() satisfies Android's non-empty field requirement while gating
        // actual credential delivery behind setAuthentication(AnchorAutofillUnlockActivity).
        val placeholderField = android.service.autofill.Field.Builder().build()
        val builder = Dataset.Builder(presentations)
            .setAuthentication(pendingIntent.intentSender)
        for (autofillId in autofillIds) {
            builder.setField(autofillId, placeholderField)
        }
        return builder.build()
    }
}
