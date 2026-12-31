package local.anchorvault.mobile.harness

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Log
import android.view.View
import android.view.ViewStructure
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Offline login form target that attaches a deterministic `webDomain` ("example.com")
 * to its Autofill ViewStructure so `AnchorAutofillService` can be exercised end-to-end
 * without external browsers or internet connectivity.
 */
class AutofillTargetActivity : Activity() {
    companion object {
        const val EXTRA_AUTO_REQUEST = "auto_request"
        const val TARGET_WEB_DOMAIN = "example.com"
    }

    private class WebDomainEditText(
        context: Context,
        private val webDomainValue: String,
    ) : EditText(context) {
        override fun onProvideAutofillStructure(structure: ViewStructure, flags: Int) {
            super.onProvideAutofillStructure(structure, flags)
            // Explicit https:// origin populates both webScheme="https" and webDomain="example.com" on API 28+.
            structure.setWebDomain("https://$webDomainValue")
        }
    }

    private lateinit var usernameField: WebDomainEditText
    private lateinit var passwordField: WebDomainEditText
    private lateinit var statusView: TextView
    private var autofillCallback: AutofillManager.AutofillCallback? = null

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 36, 24, 24)
        }
        statusView = TextView(this).apply {
            text = "Autofill Target ($TARGET_WEB_DOMAIN)"
            textSize = 15f
        }
        root.addView(statusView)

        usernameField = WebDomainEditText(this, TARGET_WEB_DOMAIN).apply {
            hint = "Username (example.com)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            setAutofillHints(View.AUTOFILL_HINT_USERNAME)
        }
        passwordField = WebDomainEditText(this, TARGET_WEB_DOMAIN).apply {
            hint = "Password"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            setAutofillHints(View.AUTOFILL_HINT_PASSWORD)
        }
        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val uLen = usernameField.text?.length ?: 0
                val pLen = passwordField.text?.length ?: 0
                if (uLen > 0 || pLen > 0) {
                    Log.i(HarnessMainActivity.TAG, "AUTOFILL_FILLED user_len=$uLen pass_len=$pLen")
                }
            }
        }
        usernameField.addTextChangedListener(watcher)
        passwordField.addTextChangedListener(watcher)

        root.addView(usernameField)
        root.addView(passwordField)
        root.addView(Button(this).apply {
            text = "Request Autofill"
            setOnClickListener { triggerAutofillRequest() }
        })
        actionBar?.hide()
        root.setOnApplyWindowInsetsListener { view, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(
                    android.view.WindowInsets.Type.systemBars() or
                        android.view.WindowInsets.Type.displayCutout() or
                        android.view.WindowInsets.Type.ime(),
                )
                view.setPadding(bars.left + 24, bars.top + 36, bars.right + 24, bars.bottom + 24)
            } else {
                view.setPadding(
                    insets.systemWindowInsetLeft + 24,
                    insets.systemWindowInsetTop + 36,
                    insets.systemWindowInsetRight + 24,
                    insets.systemWindowInsetBottom + 24,
                )
            }
            insets
        }
        setContentView(root)

        val afm = getSystemService(AutofillManager::class.java)
        val cb = object : AutofillManager.AutofillCallback() {
            override fun onAutofillEvent(view: View, event: Int) {
                Log.i(HarnessMainActivity.TAG, "AUTOFILL_CALLBACK event=$event")
                runOnUiThread { statusView.text = "Autofill event=$event" }
            }
        }
        autofillCallback = cb
        afm?.registerCallback(cb)
    }

    override fun onResume() {
        super.onResume()
        val autoReq = intent?.getBooleanExtra(EXTRA_AUTO_REQUEST, true) ?: true
        if (autoReq) {
            usernameField.postDelayed({ triggerAutofillRequest() }, 350L)
        }
    }

    override fun onDestroy() {
        autofillCallback?.let { getSystemService(AutofillManager::class.java)?.unregisterCallback(it) }
        super.onDestroy()
    }

    private fun triggerAutofillRequest() {
        usernameField.requestFocus()
        val afm = getSystemService(AutofillManager::class.java)
        val enabled = afm?.isEnabled ?: false
        val hasEnabledServices = afm?.hasEnabledAutofillServices() ?: false
        Log.i(
            HarnessMainActivity.TAG,
            "AUTOFILL_TRIGGER enabled=$enabled hasEnabledServices=$hasEnabledServices",
        )
        afm?.requestAutofill(usernameField)
    }
}
