package com.wntvpn.user

import android.content.ComponentName
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.wireguard.android.backend.GoBackend
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(AndroidJUnit4::class)
class NativeEngineTest {
    @Test fun nativeVersionAvailableWithoutVpnService() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // Constructor loads the packaged JNI library; version calls wireguard-go.
        val backend = GoBackend(context)
        val version = backend.version
        assertTrue("Native version must be nonempty", version.isNotBlank())
        assertTrue("Unexpected running tunnel", backend.runningTunnelNames.isEmpty())
        val service = ComponentName(context,
            "com.wireguard.android.backend.GoBackend\$VpnService")
        try {
            context.packageManager.getServiceInfo(service, 0)
            fail("Engine-only app must not register the upstream VPN service")
        } catch (_: PackageManager.NameNotFoundException) {
            // Expected: this milestone cannot create a VPN.
        }
    }

    @Test fun androidKeystoreAuthenticatedEncryptionRoundTrip() {
        val alias = "wnt-instrumentation-" + UUID.randomUUID()
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val payload = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val aad = "wnt-lab-key-envelope-v1".toByteArray(Charsets.UTF_8)
        try {
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build())
            val generated = generator.generateKey()
            assertNull("Wrapping key must not be exportable", generated.encoded)
            val encrypt = Cipher.getInstance("AES/GCM/NoPadding")
            encrypt.init(Cipher.ENCRYPT_MODE, generated)
            encrypt.updateAAD(aad)
            val ciphertext = encrypt.doFinal(payload)
            assertFalse(ciphertext.contentEquals(payload))

            val reopened = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = reopened.getKey(alias, null) as SecretKey
            fun decrypt(bytes: ByteArray, binding: ByteArray): ByteArray {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, encrypt.iv))
                cipher.updateAAD(binding)
                return cipher.doFinal(bytes)
            }
            val recovered = decrypt(ciphertext, aad)
            try {
                assertArrayEquals(payload, recovered)
            } finally { recovered.fill(0) }

            val tampered = ciphertext.copyOf()
            tampered[0] = (tampered[0].toInt() xor 1).toByte()
            assertThrows(AEADBadTagException::class.java) { decrypt(tampered, aad) }
            assertThrows(AEADBadTagException::class.java) {
                decrypt(ciphertext, "different-context".toByteArray(Charsets.UTF_8))
            }
        } finally {
            payload.fill(0)
            if (store.containsAlias(alias)) store.deleteEntry(alias)
        }
        assertFalse(store.containsAlias(alias))
    }
}
