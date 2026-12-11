package com.wntvpn.user

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.Proxy
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

internal class ApiError(message: String) : Exception(message)

internal fun canonicalOrigin(value: String): URI {
    try {
        val uri = URI(value)
        if (uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.rawUserInfo != null ||
            uri.rawQuery != null || uri.rawFragment != null ||
            uri.rawPath !in listOf("", "/") ||
            (uri.port != -1 && uri.port !in 1..65535)) throw ApiError("HTTPS controller origin required")
        return URI("https", null, uri.host, uri.port, null, null, null)
    } catch (e: Exception) {
        throw ApiError("HTTPS controller origin required")
    }
}

internal data class Reply(val status: Int, val body: String)
internal fun interface Transport {
    fun request(method: String, path: String, token: String?, payload: String?): Reply
}

internal class HttpsTransport(origin: String) : Transport {
    private val base = canonicalOrigin(origin)
    override fun request(method: String, path: String, token: String?, payload: String?): Reply {
        try {
            val connection = base.resolve(path).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 8000
                connection.readTimeout = 8000
                connection.useCaches = false
                connection.requestMethod = method
                connection.setRequestProperty("Accept", "application/json")
                connection.setRequestProperty("Cache-Control", "no-store")
                if (token != null) connection.setRequestProperty("Authorization", "Bearer " + token)
                if (payload != null) {
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", "application/json")
                    connection.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
                }
                val status = connection.responseCode
                if (status !in 200..299 || status == 204) return Reply(status, "")
                if (connection.contentType?.substringBefore(";")?.trim() != "application/json")
                    throw ApiError("Unexpected response type")
                val bytes = java.io.ByteArrayOutputStream()
                connection.inputStream.use { input ->
                    val buffer = ByteArray(4096)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (bytes.size() + count > 262144) throw ApiError("Response too large")
                        bytes.write(buffer, 0, count)
                    }
                }
                return Reply(status, bytes.toString("UTF-8"))
            } finally { connection.disconnect() }
        } catch (e: ApiError) { throw e }
        catch (e: Exception) { throw ApiError("Controller unavailable or invalid response") }
    }
}

internal data class Account(val id: String, val username: String)
internal data class Server(val id: String, val name: String, val region: String, val protocol: String)
internal data class Device(val id: String, val platform: String, val enabled: Boolean)
internal data class Page<T>(val items: List<T>, val more: Boolean)

internal class UserApi(private val transport: Transport) {
    private var token: String? = null
    private fun id(value: Any?): String {
        if (value !is String) throw ApiError("Invalid identifier")
        try {
            if (UUID.fromString(value).toString() != value) throw ApiError("Invalid identifier")
        } catch (e: IllegalArgumentException) { throw ApiError("Invalid identifier") }
        return value
    }

    private fun request(method: String, path: String, payload: JSONObject? = null,
                        expected: Int = 200, auth: Boolean = true): String {
        val credential = if (auth) token ?: throw ApiError("Sign in required") else null
        val reply = transport.request(method, path, credential, payload?.toString())
        if (reply.status == 401) token = null
        if (reply.status != expected) throw ApiError("Controller rejected request (HTTP ${reply.status})")
        return reply.body
    }

    private fun objectOf(raw: String): JSONObject = try { JSONObject(raw) }
        catch (e: Exception) { throw ApiError("Invalid controller response") }

    private fun account(row: JSONObject): Account {
        val username = row.opt("username") as? String ?: throw ApiError("Invalid account")
        if (row.opt("role") != "user" || row.opt("enabled") != true ||
            !Regex("[a-z0-9_.-]{3,64}").matches(username)) throw ApiError("Enabled regular user required")
        return Account(id(row.opt("id")), username)
    }

    fun login(username: String, password: String): Account {
        if (token != null) throw ApiError("Sign out first")
        if (!Regex("[A-Za-z0-9_.-]{3,64}").matches(username) || password.length !in 1..256)
            throw ApiError("Invalid credentials format")
        val response = objectOf(request("POST", "/v1/auth/login",
            JSONObject().put("username", username).put("password", password), auth = false))
        val value = response.opt("access_token") as? String ?: throw ApiError("Invalid session")
        if (!Regex("[A-Za-z0-9_-]{32,128}").matches(value) || response.opt("token_type") != "bearer")
            throw ApiError("Invalid session")
        token = value
        try {
            val row = account(response.optJSONObject("user") ?: throw ApiError("Invalid account"))
            if (row.username != username.lowercase(java.util.Locale.ROOT) || me() != row)
                throw ApiError("Unverified account")
            return row
        } catch (e: Exception) {
            try { logout() } catch (_: Exception) {}
            throw ApiError("Account verification failed")
        }
    }

    fun me(): Account = account(objectOf(request("GET", "/v1/auth/me")))

    fun logout() {
        try { if (token != null) request("POST", "/v1/auth/logout", expected = 204) }
        finally { token = null }
    }

    private fun <T> page(path: String, offset: Int, parse: (JSONObject) -> T): Page<T> {
        if (offset !in 0..100000) throw ApiError("Invalid page")
        val raw = request("GET", "$path?limit=50&offset=$offset")
        val array = try { JSONArray(raw) } catch (e: Exception) { throw ApiError("Invalid inventory") }
        if (array.length() > 50) throw ApiError("Invalid inventory")
        val seen = mutableSetOf<String>()
        val rows = (0 until array.length()).map {
            val row = array.optJSONObject(it) ?: throw ApiError("Invalid inventory")
            if (!seen.add(id(row.opt("id")))) throw ApiError("Duplicate record")
            parse(row)
        }
        return Page(rows, rows.size == 50)
    }

    private fun label(row: JSONObject, field: String, max: Int): String {
        val text = row.opt(field) as? String ?: throw ApiError("Invalid label")
        if (text.trim().length !in 1..max || text.length > max || text.any { it.isISOControl() })
            throw ApiError("Invalid label")
        return text
    }

    fun servers(offset: Int = 0): Page<Server> = page("/v1/servers", offset) { row ->
        val protocol = row.opt("protocol") as? String ?: throw ApiError("Invalid protocol")
        if (row.opt("enabled") != true || protocol !in setOf("wireguard", "amneziawg", "vless",
                "openvpn", "openvpn-cloak", "openvpn-shadowsocks", "ikev2"))
            throw ApiError("Invalid authorized server")
        Server(id(row.opt("id")), label(row, "name", 100), label(row, "region", 64), protocol)
    }

    fun devices(offset: Int = 0): Page<Device> = page("/v1/devices", offset) { row ->
        val platform = row.opt("platform") as? String ?: throw ApiError("Invalid device")
        if (platform !in setOf("windows", "android", "linux", "macos", "ios"))
            throw ApiError("Invalid device")
        Device(id(row.opt("id")), platform,
            row.opt("enabled") as? Boolean ?: throw ApiError("Invalid device state"))
    }

    fun enrollAndroid(confirmed: Boolean): String {
        if (!confirmed) throw ApiError("Explicit enrollment approval required")
        val row = objectOf(request("POST", "/v1/devices", JSONObject().put("platform", "android"),
            expected = 201))
        if (row.opt("platform") != "android") throw ApiError("Unverified enrollment; refresh inventory")
        return id(row.opt("id"))
    }
}
