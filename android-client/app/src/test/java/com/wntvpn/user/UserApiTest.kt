package com.wntvpn.user

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.UUID

class UserApiTest {
    private val userId = UUID.randomUUID().toString()
    private val deviceId = UUID.randomUUID().toString()
    private val serverId = UUID.randomUUID().toString()
    private val token = "a".repeat(43)
    private fun user(role: String = "user") = JSONObject().put("id", userId)
        .put("username", "alice").put("role", role).put("enabled", true)
    private fun loginReply(role: String = "user") = Reply(200, JSONObject()
        .put("access_token", token).put("token_type", "bearer").put("user", user(role)).toString())

    @Test fun originMustBeHttpsAndOriginOnly() {
        assertEquals("https://controller.example.org", canonicalOrigin("https://controller.example.org/").toString())
        for (invalid in listOf("http://controller.example.org", "https://user:pass@example.org",
            "https://example.org/path", "https://example.org?x=1", "https://example.org:0")) {
            assertThrows(ApiError::class.java) { canonicalOrigin(invalid) }
        }
    }

    @Test fun userCatalogEnrollmentAndLogout() {
        val calls = mutableListOf<String>()
        val api = UserApi(Transport { method, path, auth, payload ->
            calls.add(path)
            when (path) {
                "/v1/auth/login" -> {
                    assertNull(auth)
                    assertEquals("alice", JSONObject(payload!!).getString("username"))
                    loginReply()
                }
                "/v1/auth/me" -> { assertEquals(token, auth); Reply(200, user().toString()) }
                "/v1/servers?limit=50&offset=0" -> Reply(200, """[{"id":"$serverId","name":"Lab","region":"DE","protocol":"wireguard","enabled":true}]""")
                "/v1/devices?limit=50&offset=0" -> Reply(200, "[]")
                "/v1/devices" -> {
                    assertEquals("POST", method)
                    assertEquals("android", JSONObject(payload!!).getString("platform"))
                    Reply(201, """{"id":"$deviceId","platform":"android"}""")
                }
                "/v1/auth/logout" -> { assertEquals(token, auth); Reply(204, "") }
                else -> throw AssertionError("Unexpected path")
            }
        })
        assertEquals(Account(userId, "alice"), api.login("alice", "development-only"))
        assertEquals(serverId, api.servers().items.single().id)
        assertTrue(api.devices().items.isEmpty())
        assertThrows(ApiError::class.java) { api.enrollAndroid(false) }
        assertFalse(calls.contains("/v1/devices"))
        assertEquals(deviceId, api.enrollAndroid(true))
        api.logout()
        assertThrows(ApiError::class.java) { api.servers() }
    }

    @Test fun adminLoginIsRejectedAndSessionCleared() {
        var loggedOut = false
        val api = UserApi(Transport { _, path, auth, _ ->
            when (path) {
                "/v1/auth/login" -> loginReply("admin")
                "/v1/auth/logout" -> { assertEquals(token, auth); loggedOut = true; Reply(204, "") }
                else -> throw AssertionError("Unexpected path")
            }
        })
        assertThrows(ApiError::class.java) { api.login("alice", "development-only") }
        assertTrue(loggedOut)
        assertThrows(ApiError::class.java) { api.devices() }
    }

    @Test fun expiredSessionCannotBeReused() {
        var calls = 0
        val api = UserApi(Transport { _, path, _, _ ->
            calls++
            when (path) {
                "/v1/auth/login" -> loginReply()
                "/v1/auth/me" -> Reply(200, user().toString())
                else -> Reply(401, "")
            }
        })
        api.login("alice", "development-only")
        assertThrows(ApiError::class.java) { api.servers() }
        val count = calls
        assertThrows(ApiError::class.java) { api.devices() }
        assertEquals(count, calls)
    }
}
