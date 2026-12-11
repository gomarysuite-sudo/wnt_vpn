package com.wntvpn.user

import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class WireGuardLabKeysTest {
    @Test fun deriveRfc7748PublicKey() {
        // Public RFC 7748 X25519 Alice test vector, never a real credential.
        val scalar = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        val expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        fun bytes(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val key = Key.fromBase64(Base64.getEncoder().encodeToString(bytes(scalar)))
        assertArrayEquals(bytes(expected), Base64.getDecoder().decode(KeyPair(key).publicKey.toBase64()))
    }

    @Test fun disposableKeysAreDistinctAndDiscarded() {
        val first = WireGuardLabKeys.generate()
        val second = WireGuardLabKeys.generate()
        try {
            assertEquals(32, Base64.getDecoder().decode(first.publicKey()).size)
            assertNotEquals(first.publicKey(), second.publicKey())
            assertFalse(first.toString().contains(first.publicKey()))
        } finally {
            first.discard()
            second.discard()
        }
        assertThrows(ApiError::class.java) { first.publicKey() }
    }
}
