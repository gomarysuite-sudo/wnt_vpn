package com.wntvpn.lifecyclelab

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.wireguard.android.backend.BackendException
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import com.wireguard.crypto.KeyPair
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnLifecycleTest {
    @Test fun consentThenNativeTunStartAndStop() {
        // Never automate consent on a physical device.
        assertTrue("Disposable Android emulator required",
            Build.HARDWARE in setOf("ranchu", "goldfish"))
        assertEquals("1", InstrumentationRegistry.getArguments().getString("wntDisposableLab"))
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertEquals("com.wntvpn.lifecyclelab", context.packageName)
        assertNotNull("Fresh system consent required", VpnService.prepare(context))

        val backend = GoBackend(context)
        val local = KeyPair()
        val remote = KeyPair()
        val config = Config.Builder()
            .setInterface(Interface.Builder().setKeyPair(local)
                .parseAddresses("198.51.100.2/32")
                .includeApplication(context.packageName)
                .build())
            .addPeer(Peer.Builder().setPublicKey(remote.publicKey)
                .parseAllowedIPs("198.51.100.1/32")
                // Deliberately no remote endpoint, DNS or default route.
                .build())
            .build()
        val tunnel = object : Tunnel {
            @Volatile var lastState = Tunnel.State.DOWN
            override fun getName() = "wntlab"
            override fun onStateChange(newState: Tunnel.State) { lastState = newState }
        }
        try {
            // The upstream backend must reject activation before system consent.
            assertThrows(BackendException::class.java) {
                backend.setState(tunnel, Tunnel.State.UP, config)
            }
            assertEquals(Tunnel.State.DOWN, backend.getState(tunnel))
            assertTrue(backend.runningTunnelNames.isEmpty())

            ActivityScenario.launch(LabConsentActivity::class.java).use { scenario ->
                scenario.onActivity { it.requestSystemConsent() }
                val device = UiDevice.getInstance(instrumentation)
                val approve = device.wait(Until.findObject(
                    By.res("android:id/button1").pkg("com.android.vpndialogs")), 15000)
                    ?: throw AssertionError("Android system VPN consent dialog not found")
                approve.click()
                assertTrue("Lab activity did not return after consent",
                    device.wait(Until.hasObject(By.pkg(context.packageName)), 15000))
                val deadline = SystemClock.elapsedRealtime() + 15000
                var consent: Int? = null
                while (consent == null && SystemClock.elapsedRealtime() < deadline) {
                    scenario.onActivity { consent = it.consentResult }
                    if (consent == null) SystemClock.sleep(100)
                }
                assertTrue("System VPN consent not granted", consent == Activity.RESULT_OK)
                assertNull(VpnService.prepare(context))

                // Activity stays foreground while the upstream backend establishes TUN.
                assertEquals(Tunnel.State.UP, backend.setState(tunnel, Tunnel.State.UP, config))
                assertEquals(Tunnel.State.UP, tunnel.lastState)
                assertEquals(setOf("wntlab"), backend.runningTunnelNames)
                val stats = backend.getStatistics(tunnel)
                assertEquals(setOf(remote.publicKey), stats.peers().toSet())
                assertNotNull(stats.peer(remote.publicKey))
                assertEquals(0L, stats.peer(remote.publicKey)!!.latestHandshakeEpochMillis())
                assertEquals(Tunnel.State.DOWN, backend.setState(tunnel, Tunnel.State.DOWN, null))
                assertEquals(Tunnel.State.DOWN, tunnel.lastState)
                assertTrue(backend.runningTunnelNames.isEmpty())
            }
        } finally {
            // Also stop the service on failure during activation.
            try {
                backend.setState(tunnel, Tunnel.State.DOWN, null)
            } finally {
                context.stopService(Intent(context, GoBackend.VpnService::class.java))
            }
        }
        assertEquals(Tunnel.State.DOWN, backend.getState(tunnel))
    }
}
