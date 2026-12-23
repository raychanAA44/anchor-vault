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
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import org.json.JSONArray
import java.util.Arrays
import java.util.Locale

/**
 * `< 10 MB` zero-Argon2id, zero-SQLite, zero-network AutofillService.
 *
 * On each fill request it extracts web domains, unseals the 32-byte
 * `autofill_index_key` + `autofill_index.enc` through [AnchorStrongBoxKeystore],
 * queries matches via the C-ABI v2 FFI (`av_autofill_query_domain_json`), wipes the
 * key/blob buffers immediately, and builds read-only authenticated-dataset
 * suggestions. Passwords never enter the FillResponse; selecting a suggestion
 * hands off to the main vault/biometric flow through [AUTH_HANDOFF_ACTION].
 */
class AnchorAutofillService : AutofillService() {
    companion object {
        const val AUTH_HANDOFF_ACTION = "local.anchorvault.mobile.action.AUTOFILL_UNLOCK"
        const val EXTRA_ENTITY_ID = "local.anchorvault.mobile.extra.ENTITY_ID"
        const val EXTRA_DOMAIN = "local.anchorvault.mobile.extra.DOMAIN"
        const val EXTRA_AUTOFILL_IDS = "local.anchorvault.mobile.extra.AUTOFILL_IDS"
        private const val MAX_DOMAIN_CHARS = 512
        private const val MAX_AUTOFILL_IDS = 32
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
        var key: ByteArray? = null
        var blob: ByteArray? = null
        try {
            val structure = request.fillContexts.lastOrNull()?.structure
            if (structure == null) {
                callback.onSuccess(null)
                return
            }
            val domains = collectDomains(structure)
            if (domains.isEmpty()) {
                callback.onSuccess(null)
                return
            }
            autofillIds.addAll(collectAutofillIds(structure))
            if (autofillIds.isEmpty()) {
                callback.onSuccess(null)
                return
            }
            val store = AnchorStrongBoxKeystore(applicationContext)
            val vaultId = store.loadVaultId()
            val loadedKey = store.loadAutofillIndexKey()
            val loadedBlob = store.loadAutofillIndexBlob()
            key = loadedKey
            blob = loadedBlob
            for (domain in domains) {
                val json = AnchorNativeCrypto.queryDomainJson(loadedBlob, vaultId, loadedKey, domain)
                collectCandidates(json, candidates)
            }
        } catch (error: Exception) {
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
            response.addDataset(buildReadOnlyDataset(candidate, requestCode, autofillIds))
            requestCode++
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Sensitive credentials are only written by the main vault, never by this service.
        callback.onSuccess()
    }

    private fun collectDomains(structure: AssistStructure): List<String> {
        val domains = LinkedHashSet<String>()
        for (windowIndex in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(windowIndex).rootViewNode
            collectDomainsFromNode(root, domains)
        }
        return domains.toList()
    }

    private fun collectDomainsFromNode(node: AssistStructure.ViewNode, out: MutableSet<String>) {
        val domain = node.webDomain?.trim()?.lowercase(Locale.US)
        if (!domain.isNullOrEmpty() && domain.length <= MAX_DOMAIN_CHARS) {
            out.add(domain)
        }
        for (childIndex in 0 until node.childCount) {
            collectDomainsFromNode(node.getChildAt(childIndex), out)
        }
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

    private fun collectAutofillIds(structure: AssistStructure): ArrayList<AutofillId> {
        val usernameIds = LinkedHashSet<AutofillId>()
        val otherIds = LinkedHashSet<AutofillId>()
        val passwordIds = LinkedHashSet<AutofillId>()
        for (windowIndex in 0 until structure.windowNodeCount) {
            collectAutofillIdsFromNode(
                structure.getWindowNodeAt(windowIndex).rootViewNode,
                usernameIds,
                otherIds,
                passwordIds,
            )
        }
        val ordered = ArrayList<AutofillId>(MAX_AUTOFILL_IDS)
        for (id in usernameIds + otherIds + passwordIds) {
            if (ordered.size >= MAX_AUTOFILL_IDS) {
                break
            }
            ordered.add(id)
        }
        return ordered
    }

    private fun collectAutofillIdsFromNode(
        node: AssistStructure.ViewNode,
        usernameIds: MutableSet<AutofillId>,
        otherIds: MutableSet<AutofillId>,
        passwordIds: MutableSet<AutofillId>,
    ) {
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
            val hints = node.autofillHints ?: emptyArray()
            when {
                hints.any { it == View.AUTOFILL_HINT_PASSWORD } -> passwordIds.add(id)
                hints.any { it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS } ->
                    usernameIds.add(id)
                else -> otherIds.add(id)
            }
        }
        for (childIndex in 0 until node.childCount) {
            collectAutofillIdsFromNode(
                node.getChildAt(childIndex),
                usernameIds,
                otherIds,
                passwordIds,
            )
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
    ): Dataset {
        val context: Context = applicationContext
        val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_2)
        presentation.setTextViewText(android.R.id.text1, candidate.displayName)
        presentation.setTextViewText(android.R.id.text2, candidate.domain)
        val handoff = Intent(context, AnchorAutofillUnlockActivity::class.java)
            .setAction(AUTH_HANDOFF_ACTION)
            .putExtra(EXTRA_ENTITY_ID, candidate.entityId)
            .putExtra(EXTRA_DOMAIN, candidate.domain)
            .putParcelableArrayListExtra(EXTRA_AUTOFILL_IDS, autofillIds)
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
