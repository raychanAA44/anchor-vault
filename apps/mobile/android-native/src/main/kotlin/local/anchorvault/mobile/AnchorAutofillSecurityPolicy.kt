package local.anchorvault.mobile

import java.util.Locale

/**
 * Pure-Kotlin, zero-Android-dependency security policy for [AnchorAutofillService].
 *
 * Enforces `ADV-21` (`AutoFail` / `AutoSpill`) boundaries:
 * 1. Rejects untrusted third-party hosts/WebViews that forge `webDomain`.
 * 2. Rejects plaintext `http` or any non-`https` web scheme (fail-closed across the tree).
 * 3. Isolates cross-origin iframes per node so only fields strictly matching the primary
 *    top-frame HTTPS domain enter a `Dataset`, and rejects ambiguous/cross-origin focus.
 */
object AnchorAutofillSecurityPolicy {
    const val MAX_DOMAIN_CHARS = 512
    const val MAX_AUTOFILL_IDS = 32

    val TRUSTED_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.fenix",
        "com.brave.browser",
        "com.duckduckgo.mobile.android",
        "app.vanadium.browser",
        "com.sec.android.app.sbrowser",
        "com.opera.browser",
    )

    enum class AutofillFieldKind {
        USERNAME,
        PASSWORD,
        OTHER,
    }

    enum class RejectReason {
        EMPTY_TREE,
        UNTRUSTED_HOST,
        INSECURE_SCHEME,
        MALFORMED_DOMAIN,
        NO_VALID_DOMAIN,
        CROSS_ORIGIN_CONFLICT,
        NO_ELIGIBLE_FIELDS,
    }

    data class AutofillTreeNode<T>(
        val id: T? = null,
        val fieldKind: AutofillFieldKind? = null,
        val webDomain: String? = null,
        val webScheme: String? = null,
        val isFocused: Boolean = false,
        val children: List<AutofillTreeNode<T>> = emptyList(),
    )

    data class EligibleField<T>(
        val id: T,
        val kind: AutofillFieldKind,
    )

    data class AutofillEvaluation<T>(
        val allowed: Boolean,
        val targetDomain: String? = null,
        val eligibleIds: List<T> = emptyList(),
        val eligibleFields: List<EligibleField<T>> = emptyList(),
        val rejectReason: RejectReason? = null,
    )

    private data class ResolvedField<T>(
        val id: T,
        val kind: AutofillFieldKind,
        val domain: String,
        val scheme: String?,
        val isFocused: Boolean,
    )

    private data class ParsedWebOrigin(
        val domain: String?,
        val scheme: String?,
        val malformed: Boolean,
    )

    fun <T> evaluate(
        servicePackageName: String,
        clientPackageName: String?,
        roots: List<AutofillTreeNode<T>>,
    ): AutofillEvaluation<T> {
        if (roots.isEmpty()) {
            return reject(RejectReason.EMPTY_TREE)
        }
        val servicePkg = servicePackageName.trim()
        val clientPkg = clientPackageName?.trim().orEmpty()
        val isSamePackageHarness = servicePkg.isNotEmpty() && clientPkg == servicePkg
        val isTrustedBrowser = clientPkg in TRUSTED_BROWSER_PACKAGES
        if (!isSamePackageHarness && !isTrustedBrowser) {
            return reject(RejectReason.UNTRUSTED_HOST)
        }

        val resolvedFields = ArrayList<ResolvedField<T>>()
        var topDomain: String? = null
        var topDomainDepth = Int.MAX_VALUE
        var topDomainFromContainer = false
        var topDomainHasPeerConflict = false
        var hasInsecureScheme = false
        var hasMalformedDomain = false
        var sawAnyDomain = false

        fun walk(
            node: AutofillTreeNode<T>,
            inheritedDomain: String?,
            inheritedScheme: String?,
            depth: Int,
        ) {
            val rawDomain = node.webDomain
            val rawScheme = node.webScheme?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }

            var effectiveDomain = inheritedDomain
            var effectiveScheme = inheritedScheme

            if (rawDomain != null) {
                sawAnyDomain = true
                val parsed = parseWebOrigin(rawDomain, rawScheme)
                if (parsed.malformed) {
                    hasMalformedDomain = true
                    effectiveDomain = null
                    effectiveScheme = parsed.scheme
                } else {
                    effectiveDomain = parsed.domain
                    // Never inherit parent's https scheme across a newly declared webDomain boundary.
                    effectiveScheme = parsed.scheme
                    if (effectiveDomain != null) {
                        if (topDomain == null) {
                            topDomain = effectiveDomain
                            topDomainDepth = depth
                            topDomainFromContainer = node.children.isNotEmpty()
                        } else if (depth == topDomainDepth && effectiveDomain != topDomain) {
                            topDomainHasPeerConflict = true
                        }
                    }
                }
            } else if (rawScheme != null) {
                effectiveScheme = rawScheme
            }

            if (effectiveScheme != null && effectiveScheme != "https") {
                hasInsecureScheme = true
            }
            // Fail-closed across all hosts (trusted browsers & harness): a webDomain without https scheme is insecure.
            if (effectiveDomain != null && effectiveScheme != "https") {
                hasInsecureScheme = true
            }

            if (node.id != null && node.fieldKind != null && effectiveDomain != null) {
                resolvedFields.add(
                    ResolvedField(
                        id = node.id,
                        kind = node.fieldKind,
                        domain = effectiveDomain,
                        scheme = effectiveScheme,
                        isFocused = node.isFocused,
                    ),
                )
            }

            for (child in node.children) {
                walk(child, effectiveDomain, effectiveScheme, depth + 1)
            }
        }

        for (root in roots) {
            walk(root, inheritedDomain = null, inheritedScheme = null, depth = 0)
        }

        if (hasInsecureScheme) {
            return reject(RejectReason.INSECURE_SCHEME)
        }
        if (hasMalformedDomain) {
            return reject(RejectReason.MALFORMED_DOMAIN)
        }
        if (!sawAnyDomain || topDomain == null) {
            return reject(RejectReason.NO_VALID_DOMAIN)
        }
        if (topDomainHasPeerConflict) {
            return reject(RejectReason.CROSS_ORIGIN_CONFLICT)
        }

        val primaryDomain = topDomain!!
        val focusedWithDomain = resolvedFields.filter { it.isFocused }
        if (focusedWithDomain.any { it.domain != primaryDomain }) {
            return reject(RejectReason.CROSS_ORIGIN_CONFLICT)
        }
        val distinctFieldDomains = resolvedFields.mapTo(LinkedHashSet()) { it.domain }
        if (distinctFieldDomains.size > 1 && focusedWithDomain.isEmpty() && !topDomainFromContainer) {
            return reject(RejectReason.CROSS_ORIGIN_CONFLICT)
        }

        // Strict per-node same-origin filtering: cross-origin iframe fields are stripped.
        val usernameIds = LinkedHashSet<T>()
        val otherIds = LinkedHashSet<T>()
        val passwordIds = LinkedHashSet<T>()
        for (field in resolvedFields) {
            if (field.domain != primaryDomain) {
                continue
            }
            if (field.scheme != "https") {
                return reject(RejectReason.INSECURE_SCHEME)
            }
            when (field.kind) {
                AutofillFieldKind.USERNAME -> usernameIds.add(field.id)
                AutofillFieldKind.PASSWORD -> passwordIds.add(field.id)
                AutofillFieldKind.OTHER -> otherIds.add(field.id)
            }
        }

        val orderedIds = ArrayList<T>(MAX_AUTOFILL_IDS)
        val orderedFields = ArrayList<EligibleField<T>>(MAX_AUTOFILL_IDS)
        val seenIds = LinkedHashSet<T>()
        fun appendBucket(ids: Set<T>, kind: AutofillFieldKind) {
            for (id in ids) {
                if (orderedIds.size >= MAX_AUTOFILL_IDS) {
                    return
                }
                if (seenIds.add(id)) {
                    orderedIds.add(id)
                    orderedFields.add(EligibleField(id = id, kind = kind))
                }
            }
        }
        appendBucket(usernameIds, AutofillFieldKind.USERNAME)
        appendBucket(otherIds, AutofillFieldKind.OTHER)
        appendBucket(passwordIds, AutofillFieldKind.PASSWORD)

        if (orderedIds.isEmpty()) {
            return reject(RejectReason.NO_ELIGIBLE_FIELDS)
        }
        return AutofillEvaluation(
            allowed = true,
            targetDomain = primaryDomain,
            eligibleIds = orderedIds,
            eligibleFields = orderedFields,
            rejectReason = null,
        )
    }

    private fun parseWebOrigin(rawDomain: String, explicitScheme: String?): ParsedWebOrigin {
        val trimmed = rawDomain.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_DOMAIN_CHARS) {
            return ParsedWebOrigin(domain = null, scheme = explicitScheme, malformed = true)
        }
        var extractedScheme = explicitScheme
        var hostPart = trimmed
        val schemeSep = hostPart.indexOf("://")
        if (schemeSep >= 0) {
            val inlineScheme = hostPart.substring(0, schemeSep).trim().lowercase(Locale.US)
            if (inlineScheme.isEmpty()) {
                return ParsedWebOrigin(domain = null, scheme = explicitScheme, malformed = true)
            }
            if (extractedScheme != null && extractedScheme != inlineScheme) {
                return ParsedWebOrigin(domain = null, scheme = inlineScheme, malformed = true)
            }
            extractedScheme = inlineScheme
            hostPart = hostPart.substring(schemeSep + 3)
            val slashIdx = hostPart.indexOf('/')
            if (slashIdx >= 0) {
                hostPart = hostPart.substring(0, slashIdx)
            }
        }
        val normalized = hostPart.trim().lowercase(Locale.US).trimEnd('.')
        if (!isValidHost(normalized)) {
            return ParsedWebOrigin(domain = null, scheme = extractedScheme, malformed = true)
        }
        return ParsedWebOrigin(domain = normalized, scheme = extractedScheme, malformed = false)
    }

    private fun isValidHost(host: String): Boolean {
        if (host.isEmpty() || host.length > MAX_DOMAIN_CHARS) {
            return false
        }
        if (!host.contains('.') || host.startsWith('.') || host.endsWith('.') || host.contains("..")) {
            return false
        }
        val labels = host.split('.')
        for (label in labels) {
            if (label.isEmpty() || label.length > 63 || label.startsWith('-') || label.endsWith('-')) {
                return false
            }
            for (ch in label) {
                val ok = (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-'
                if (!ok) {
                    return false
                }
            }
        }
        return true
    }

    private fun <T> reject(reason: RejectReason): AutofillEvaluation<T> =
        AutofillEvaluation(allowed = false, targetDomain = null, eligibleIds = emptyList(), rejectReason = reason)
}
