# WNT VPN User for Android — development foundation

Separate native Kotlin app. Development application ID: com.wntvpn.user
(provisional); Android API 26 minimum, compile 36 / target 35 for this test
baseline, JDK 17, AGP 8.10.1, Kotlin 2.0.21, Gradle 8.11.1.

Open this directory in Android Studio or use an installed Gradle 8.11.1:

    gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug

Requires Android SDK platform 36 and build-tools 35.0.0. CI builds a debug APK
and runs JVM tests; it does not publish an artifact or release.

Configure a trusted HTTPS controller origin manually. The app verifies
the regular user account, lists authorized servers and registered devices
with pagination, and enrolls Android devices only after confirmation.
No administrator routes or SSH. Cleartext, redirects and environment
proxies are disabled; normal Android TLS verification is used. The
session token is in memory only. There is no credential persistence,
analytics, advertising or background monitoring. On Activity destruction
the client attempts logout, but process termination can leave a session
valid until controller expiry.

This is not a VPN tunnel app yet: no enabled VpnService, credentials, routing,
Kill Switch, working tunnel or release signature. The displayed catalog is
authorization data, never proof of connectivity. Unit tests use fake
transport, not an actual Android device or TLS connection. Device testing,
verified engine integration, consent UI and secure Android key custody
remain gates. Do not distribute or submit this development APK to Play.


## Debug-only upstream WireGuard engine gate

The debug variant resolves the official Maven Central dependency
`com.wireguard.android:tunnel:1.0.20260102`, with Java core-library
desugaring enabled. The compile SDK and supported AGP/Gradle versions
are updated; target SDK and minimum Android version are unchanged.

The laboratory key adapter uses the upstream KeyPair implementation.
JVM tests exercise an RFC 7748 public test vector, disposable generation
and disposal. The debug APK packaging gate requires ELF libwg-go.so
entries for arm64-v8a and x86_64. The upstream VpnService declaration
is deliberately removed from the debug merged manifest and checked in
CI. Release builds do not depend on this debug-only engine.

These tests do not load or execute the native library on Android, start
a VPN, provision a server, persist keys, or validate real traffic.
No credentials are generated for deployment. Source/binary provenance
and license review, verified controller-issued configuration, Android
key custody, service lifecycle, consent, real-device traffic and leak
tests remain necessary before enabling the service or distributing APKs.

References:
- https://git.zx2c4.com/wireguard-android/about/
- https://central.sonatype.com/artifact/com.wireguard.android/tunnel/1.0.20260102
- https://developer.android.com/build/releases/agp-8-10-0-release-notes
- https://www.rfc-editor.org/rfc/rfc7748


## Android native runtime laboratory

CI additionally boots a disposable x86_64 Android API 35 emulator and
runs connectedDebugAndroidTest. The native runtime test constructs the
upstream GoBackend, invokes its JNI version method, requires an empty
running-tunnel set and checks that the VPN service is not registered.
A separate instrumentation test creates a disposable non-exportable
Android Keystore AES key, tests authenticated encryption, recovery after
reopening Keystore, rejection of modified ciphertext or associated data,
and deletes the temporary alias.

This is a runtime smoke test and a platform key-protection feasibility
test, not a persistent VPN key vault or hardware-backed security claim.
No VPN service is enabled, no tunnel starts and no user credentials or
production endpoints are used. ARM64 execution, device-specific key
custody, secure configuration issuance, VPN lifecycle and packet/leak
tests remain open. Emulator startup or missing instrumentation
capability is a CI failure, not a skipped success.

References:
- https://git.zx2c4.com/wireguard-android/about/
- https://github.com/ReactiveCircus/android-emulator-runner


## Laboratory tunnel configuration adapter

The debug variant can translate the fixed public parameter contract
`wireguard_isolated_lab_v1` from the controller-to-kernel laboratory
into the upstream Android WireGuard Config object using a locally
generated KeyPair. Exact schema, canonical identifiers, expected
intent/server binding, nonzero canonical server public key, and the
fixed IPv4 documentation-range endpoint and addresses are required.
Unexpected fields, default routes, custom DNS and same client/server
key are rejected. Instrumentation tests inspect the resulting upstream
configuration on Android without logging its private key material.

This is not a general configuration importer or a VPN connection.
The caller must obtain parameters from a trusted serialized laboratory
flow; the JSON and its identifiers do not independently authenticate
the server or prove freshness. No HTTP parameter endpoint, persistent
key custody, VPN service, public network routing or DNS is enabled.
The native engine still cannot activate a tunnel in this build.


## Smart Connection selection policy

The Android Kotlin policy mirrors the Windows latency and protocol-health
rules: at most 50 eligible endpoints, three samples each, maximum 3000 ms
per sample and 60 seconds freshness. Rank reliable results before median
delay, with stable UUID ordering. Only fresh exact-profile authenticated
data-path observations and comparable authenticated-probe latency can enter
the verified recommendation. Port reachability or handshake alone is not
proof of VPN traffic. Old profile versions, stale evidence and measurements
from another network are excluded. Unit tests cover the same scenarios
as the Windows policy, but no shared cross-language fixture runner exists.

This is a pure policy module, not a probe adapter or connection manager.
No network requests or UI integration are added. The future caller must
verify profile identity, filter account/device grants and policy, bind
observations to the active session and network, and enforce routing and
kill-switch constraints. No VPN readiness or availability is inferred
from synthetic test observations.
