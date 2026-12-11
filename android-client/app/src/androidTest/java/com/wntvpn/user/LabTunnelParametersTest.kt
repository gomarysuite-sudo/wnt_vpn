package com.wntvpn.user

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.wireguard.crypto.KeyPair
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LabTunnelParametersTest {
    private val intentId = "73eb2616-669d-430d-8fe1-9927ab7493f6"
    private val serverId = "a41e441d-f001-4bea-8e10-f5f5ba836d54"

    private fun parameters(key: String) = JSONObject()
        .put("kind", "wireguard_isolated_lab_v1")
        .put("intent_id", intentId).put("server_id", serverId)
        .put("server_public_key", key)
        .put("endpoint", "192.0.2.1").put("port", 51820)
        .put("client_address", "198.51.100.2/32")
        .put("allowed_ip", "198.51.100.1/32")

    @Test fun buildExactIsolatedConfig() {
        val client = KeyPair()
        val server = KeyPair()
        val parsed = LabTunnelParameters.parse(parameters(server.publicKey.toBase64()),
            intentId, serverId)
        val config = parsed.buildForLocalKey(client)
        val local = config.getInterface()
        assertTrue(local.keyPair.publicKey == client.publicKey)
        assertEquals(setOf("198.51.100.2/32"), local.addresses.map { it.toString() }.toSet())
        assertTrue(local.dnsServers.isEmpty())
        assertTrue(local.dnsSearchDomains.isEmpty())
        assertTrue(local.includedApplications.isEmpty())
        assertTrue(local.excludedApplications.isEmpty())
        assertEquals(1, config.peers.size)
        val peer = config.peers.single()
        assertTrue(peer.publicKey == server.publicKey)
        assertEquals(setOf("198.51.100.1/32"), peer.allowedIps.map { it.toString() }.toSet())
        assertEquals("192.0.2.1:51820", peer.endpoint.get().toString())
        assertFalse(peer.preSharedKey.isPresent)
        assertFalse(peer.persistentKeepalive.isPresent)
        // Do not stringify the Config: upstream serialization can contain the private key.
    }

    @Test fun rejectUnapprovedFieldsAndKeyIdentity() {
        val client = KeyPair()
        val serverKey = KeyPair().publicKey.toBase64()
        for ((field, value) in listOf(
            "kind" to "wireguard",
            "intent_id" to serverId,
            "server_id" to intentId,
            "endpoint" to "example.org",
            "port" to "51820",
            "port" to 51821,
            "client_address" to "198.51.100.3/32",
            "allowed_ip" to "0.0.0.0/0",
            "allowed_ip" to "::/0",
            "server_public_key" to "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "private_key" to "unexpected",
            "dns" to "unexpected",
            "PostUp" to "unexpected"
        )) {
            assertThrows(ApiError::class.java) {
                LabTunnelParameters.parse(parameters(serverKey).put(field, value), intentId, serverId)
            }
        }
        assertThrows(ApiError::class.java) {
            LabTunnelParameters.parse(parameters(serverKey).apply { remove("port") }, intentId, serverId)
        }
        assertThrows(ApiError::class.java) {
            LabTunnelParameters.parse(parameters(client.publicKey.toBase64()), intentId, serverId)
                .buildForLocalKey(client)
        }
    }
}
