package local.anchorvault.mobile

import local.anchorvault.mobile.AnchorAutofillSecurityPolicy.AutofillFieldKind

/**
 * Pure-Kotlin, zero-Android-SDK field-assignment planner for [AnchorAutofillUnlockActivity].
 *
 * Eliminates the two-step login plaintext password leak (`N1`):
 * - `USERNAME` fields receive ONLY `username` (never fall back to `password`).
 * - `PASSWORD` fields receive ONLY `password` (never fall back to `username`).
 * - `OTHER` fields are never filled with credentials (fail-closed).
 * - Missing, mismatched, or unrecognized kind arrays fail closed (`null`).
 */
object AnchorAutofillFillPlanner {
    const val MAX_TARGETS = AnchorAutofillSecurityPolicy.MAX_AUTOFILL_IDS

    data class FieldTarget<T>(
        val id: T,
        val kind: AutofillFieldKind,
    )

    data class FillAssignment<T>(
        val id: T,
        val kind: AutofillFieldKind,
        val value: String,
    )

    fun parseKindNames(rawKindNames: List<String>?): List<AutofillFieldKind>? {
        if (rawKindNames.isNullOrEmpty() || rawKindNames.size > MAX_TARGETS) {
            return null
        }
        val parsed = ArrayList<AutofillFieldKind>(rawKindNames.size)
        for (raw in rawKindNames) {
            val kind = when (raw.trim()) {
                AutofillFieldKind.USERNAME.name -> AutofillFieldKind.USERNAME
                AutofillFieldKind.PASSWORD.name -> AutofillFieldKind.PASSWORD
                AutofillFieldKind.OTHER.name -> AutofillFieldKind.OTHER
                else -> return null
            }
            parsed.add(kind)
        }
        return parsed
    }

    fun <T> zipTargets(
        ids: List<T>?,
        rawKindNames: List<String>?,
    ): List<FieldTarget<T>>? {
        if (ids.isNullOrEmpty() || ids.size > MAX_TARGETS) {
            return null
        }
        val kinds = parseKindNames(rawKindNames) ?: return null
        if (ids.size != kinds.size) {
            return null
        }
        val out = ArrayList<FieldTarget<T>>(ids.size)
        for (index in ids.indices) {
            out.add(FieldTarget(id = ids[index], kind = kinds[index]))
        }
        return out
    }

    fun <T> planAssignments(
        targets: List<FieldTarget<T>>,
        username: String,
        password: String,
    ): List<FillAssignment<T>> {
        if (targets.isEmpty() || targets.size > MAX_TARGETS) {
            return emptyList()
        }
        val out = ArrayList<FillAssignment<T>>(targets.size)
        for (target in targets) {
            when (target.kind) {
                AutofillFieldKind.USERNAME -> {
                    if (username.isNotEmpty()) {
                        out.add(FillAssignment(target.id, AutofillFieldKind.USERNAME, username))
                    }
                }
                AutofillFieldKind.PASSWORD -> {
                    if (password.isNotEmpty()) {
                        out.add(FillAssignment(target.id, AutofillFieldKind.PASSWORD, password))
                    }
                }
                AutofillFieldKind.OTHER -> {
                    // Fail-closed: never place password or username into unclassified fields.
                }
            }
        }
        return out
    }
}
