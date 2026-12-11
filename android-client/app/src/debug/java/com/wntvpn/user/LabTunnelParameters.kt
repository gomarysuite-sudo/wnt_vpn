package com.wntvpn.user

import com.wireguard.config.Config
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import org.json.JSONObject
import java.util.UUID
import java.util.Base64

/**
 * Debug-only adapter for the controller's wireguard_isolated_lab_v1 contract.
 * No HTTP delivery, service activation, general config import or default route.
 * The caller must obtain parameters from the trusted, serialized lab flow.
 * Identifiers alone do not authenticate the document or prove freshness.
 */
internal class LabTunnelParameters private constructor(
    private val serverPublicKey: Key
) {
    companion object {
        private val fields = setOf("kind", "intent_id", "server_id", "server_public_key",
            "endpoint", "port", "client_address", "allowed_ip")

        private fun canonicalUuid(value: String): String {
            try {
                if (UUID.fromString(value).toString() != value) throw IllegalArgumentException()
                return value
            } catch (_: IllegalArgumentException) {
                throw ApiError("Invalid laboratory identifier")
            }
        }

        fun parse(row: JSONObject, expectedIntentId: String,
                  expectedServerId: String): LabTunnelParameters {
            try {
                if (row.keys().asSequence().toSet() != fields ||
                    row.opt("kind") != "wireguard_isolated_lab_v1" ||
                    row.opt("intent_id") != canonicalUuid(expectedIntentId) ||
                    row.opt("server_id") != canonicalUuid(expectedServerId) ||
                    row.opt("endpoint") != "192.0.2.1" ||
                    row.opt("port") !is Int || row.opt("port") != 51820 ||
                    row.opt("client_address") != "198.51.100.2/32" ||
                    row.opt("allowed_ip") != "198.51.100.1/32")
                    throw ApiError("Invalid or unapproved laboratory parameters")
                val encoded = row.opt("server_public_key") as? String
                    ?: throw ApiError("Invalid laboratory server key")
                if (encoded.length != 44) throw ApiError("Invalid laboratory server key")
                val bytes = Base64.getDecoder().decode(encoded)
                if (bytes.size != 32 || bytes.all { it == 0.toByte() } ||
                    Base64.getEncoder().encodeToString(bytes) != encoded)
                    throw ApiError("Invalid laboratory server key")
                return LabTunnelParameters(Key.fromBase64(encoded))
            } catch (e: ApiError) { throw e }
            catch (_: Exception) { throw ApiError("Invalid laboratory parameters") }
        }
    }

    /** Upstream Config retains key material: never serialize it into logs or files. */
    fun buildForLocalKey(pair: KeyPair): Config {
        if (pair.publicKey == serverPublicKey)
            throw ApiError("Client and server key must differ")
        try {
            return Config.Builder()
                .setInterface(Interface.Builder().setKeyPair(pair)
                    .parseAddresses("198.51.100.2/32").build())
                .addPeer(Peer.Builder().setPublicKey(serverPublicKey)
                    .parseEndpoint("192.0.2.1:51820")
                    .parseAllowedIPs("198.51.100.1/32").build())
                .build()
        } catch (_: Exception) {
            throw ApiError("Cannot build isolated laboratory configuration")
        }
    }

    override fun toString(): String = "LabTunnelParameters(redacted)"
}
