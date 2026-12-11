package com.wntvpn.user

import com.wireguard.crypto.KeyPair

/** Disposable upstream WireGuard keys, never registered or persisted. */
internal class WireGuardLabKeys private constructor(private var pair: KeyPair?) {
    fun publicKey(): String = pair?.publicKey?.toBase64()
        ?: throw ApiError("Disposable key already discarded")

    // Drops our reference, not a guarantee of JVM memory erasure.
    fun discard() { pair = null }
    override fun toString(): String = "WireGuardLabKeys(redacted)"

    companion object {
        fun generate(): WireGuardLabKeys = WireGuardLabKeys(KeyPair())
    }
}
