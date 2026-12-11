# Android VPN lifecycle lab

Separate debug-only application ID: com.wntvpn.lifecyclelab.
No launcher, exported activity, release variant, production configuration
or connection UI. The regular WNT VPN User APK still removes the upstream
VpnService declaration. The lab disables Always-On support.

The required Android CI instrumentation test starts on a fresh disposable
Android emulator, checks that the original GoBackend rejects activation
before consent, opens the actual Android system VPN consent dialog, and
accepts it using UIAutomator only on an emulator with an explicit test
argument. The foreground test Activity then allows GoBackend to establish
TUN. The test verifies the native running state and peer statistics, stops
the tunnel, and checks DOWN state. Cleanup requests service termination
even on failure.

The test generates disposable keys locally, configures only its own
application with documentation-range IPv4 addresses and one /32 route,
and sets no remote endpoint, DNS, default route or keepalive. It intentionally
expects no handshake; it cannot demonstrate packet delivery, leak protection
or real VPN connectivity. The Android emulator is disposable and must not
contain user data. Do not run consent automation on a physical device.

A future separate lab must test a genuine peer handshake and traffic.
No APK from this lab is a user release.
