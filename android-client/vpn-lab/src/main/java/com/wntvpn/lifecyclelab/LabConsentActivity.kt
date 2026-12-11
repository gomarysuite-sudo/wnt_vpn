package com.wntvpn.lifecyclelab

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.TextView

/** Non-exported, no launcher, no persistent configuration or tunnel controls. */
class LabConsentActivity : Activity() {
    var consentResult: Int? = null
        private set

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(TextView(this).apply {
            text = "WNT VPN disposable emulator lifecycle test"
        })
    }

    @Suppress("DEPRECATION")
    fun requestSystemConsent() {
        val intent = VpnService.prepare(this)
            ?: throw IllegalStateException("Fresh lab emulator consent required")
        startActivityForResult(intent, 101)
    }

    @Deprecated("Lab-only Activity result callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 101) consentResult = resultCode
    }
}
