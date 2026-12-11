package com.wntvpn.user

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private var api: UserApi? = null // accessed only on worker
    private var account: Account? = null // UI thread only
    private var closed = false
    private var busy = false
    private lateinit var body: LinearLayout
    private lateinit var status: TextView
    private lateinit var origin: EditText
    private lateinit var username: EditText
    private lateinit var password: EditText
    private var serverOffset = 0
    private var deviceOffset = 0
    private val controls = mutableListOf<View>()
    private val accent = Color.rgb(255, 146, 46)
    private val backgroundColorValue = Color.rgb(23, 25, 29)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val scroll = ScrollView(this).apply { isFillViewport = true; fitsSystemWindows = true }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
            setBackgroundColor(backgroundColorValue)
            fitsSystemWindows = true
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        scroll.addView(root)
        root.addView(text("WNT VPN USER", 28f, accent))
        root.addView(text("WHY NOT TEAM  |  Development client", 14f))
        root.addView(text("VPN unavailable — tunnel engine not integrated", 16f, accent))
        status = text("", 14f)
        root.addView(status)
        body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(body)
        setContentView(scroll)
        showLogin()
    }

    private fun text(value: String, size: Float = 16f, color: Int = Color.WHITE) =
        TextView(this).apply { text = value; textSize = size; setTextColor(color); setPadding(0, 10, 0, 10) }

    private fun reset() { body.removeAllViews(); controls.clear() }
    private fun field(hintText: String, kind: Int): EditText =
        EditText(this).apply {
            hint = hintText; inputType = kind
            setSingleLine(true); isSaveEnabled = false
            setTextColor(Color.WHITE); setHintTextColor(Color.LTGRAY)
            body.addView(this); controls.add(this)
        }
    private fun button(label: String, enabled: Boolean = true, action: () -> Unit) =
        Button(this).apply {
            text = label; isEnabled = enabled && !busy
            setOnClickListener { if (!busy && !closed) action() }
            body.addView(this)
            if (enabled) controls.add(this)
        }

    private fun showLogin(message: String = "Sign in to your approved HTTPS controller.") {
        account = null; serverOffset = 0; deviceOffset = 0
        reset()
        status.text = message
        origin = field("https://controller.example.org", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        username = field("Username", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        password = field("Password", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        button("Sign in") {
            val host = origin.text.toString().trim()
            val name = username.text.toString()
            val secret = password.text.toString()
            password.text.clear()
            try { canonicalOrigin(host) } catch (e: ApiError) {
                status.text = e.message; return@button
            }
            submit({
                val client = UserApi(HttpsTransport(host))
                api = client
                client.login(name, secret)
            }) { user ->
                account = user
                refresh()
            }
        }
    }

    private fun <T> submit(task: () -> T, done: (T) -> Unit) {
        if (busy || closed) return
        busy = true
        controls.forEach { it.isEnabled = false }
        status.text = "Contacting controller..."
        worker.execute {
            try {
                val result = task()
                runOnUiThread {
                    if (!closed) {
                        busy = false
                        controls.forEach { it.isEnabled = true }
                        done(result)
                    }
                }
            } catch (e: Exception) {
                try { api?.logout() } catch (_: Exception) {}
                api = null
                val message = if (e is ApiError) e.message ?: "Request failed" else "Request failed"
                runOnUiThread {
                    if (!closed) {
                        busy = false
                        showLogin("$message. Sign in again; refresh before retrying enrollment.")
                    }
                }
            }
        }
    }

    private fun refresh() {
        val expected = account ?: return
        val sOffset = serverOffset
        val dOffset = deviceOffset
        reset()
        body.addView(text("Loading authorized account inventory..."))
        submit({
            val client = api ?: throw ApiError("Sign in required")
            if (client.me() != expected) throw ApiError("Account identity changed")
            client.servers(sOffset) to client.devices(dOffset)
        }) { (servers, devices) ->
            showInventory(expected, servers, devices)
        }
    }

    private fun showInventory(user: Account, servers: Page<Server>, devices: Page<Device>) {
        reset()
        status.text = "Account: ${user.username} — no VPN connection"
        body.addView(text("Authorized servers", 20f, accent))
        if (servers.items.isEmpty()) body.addView(text("No servers on this page."))
        servers.items.forEach { body.addView(text("${it.name} | ${it.region} | ${it.protocol}")) }
        button("Previous servers", serverOffset > 0) { serverOffset -= 50; refresh() }
        button("Next servers", servers.more && serverOffset < 100000) { serverOffset += 50; refresh() }
        body.addView(text("Registered devices", 20f, accent))
        if (devices.items.isEmpty()) body.addView(text("No devices on this page."))
        devices.items.forEach {
            body.addView(text("${it.platform} — ${if (it.enabled) "enabled" else "disabled"}\n${it.id}"))
        }
        button("Previous devices", deviceOffset > 0) { deviceOffset -= 50; refresh() }
        button("Next devices", devices.more && deviceOffset < 100000) { deviceOffset += 50; refresh() }
        button("Enroll Android device") {
            AlertDialog.Builder(this).setTitle("Enroll device")
                .setMessage("Create a new Android device record? This does not provision VPN credentials.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Enroll") { _, _ ->
                    submit({
                        val client = api ?: throw ApiError("Sign in required")
                        if (client.me() != user) throw ApiError("Account identity changed")
                        client.enrollAndroid(true)
                    }) { id ->
                        AlertDialog.Builder(this).setTitle("Device enrolled")
                            .setMessage("Device ID: $id\nNo VPN credential has been provisioned.")
                            .setPositiveButton("OK", null).show()
                        refresh()
                    }
                }.show()
        }
        button("Refresh") { refresh() }
        button("Sign out") {
            submit({ try { api?.logout() } finally { api = null } }) { showLogin() }
        }
    }

    override fun onDestroy() {
        closed = true
        // Serialized best-effort logout; the controller also enforces expiry.
        worker.execute { try { api?.logout() } catch (_: Exception) {} finally { api = null } }
        worker.shutdown()
        super.onDestroy()
    }
}
