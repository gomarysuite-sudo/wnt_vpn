# WNT VPN User for Android — development foundation

Separate native Kotlin app. Development application ID: com.wntvpn.user
(provisional); Android API 26 minimum, compile/target 35 for this test
baseline, JDK 17, AGP 8.7.3, Kotlin 2.0.21, Gradle 8.9.

Open this directory in Android Studio or use an installed Gradle 8.9:

    gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug

Requires Android SDK platform 35 and build-tools. CI builds a debug APK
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

This is not a VPN tunnel app yet: no VpnService, credentials, routing,
Kill Switch, engine or release signature. The displayed catalog is
authorization data, never proof of connectivity. Unit tests use fake
transport, not an actual Android device or TLS connection. Device testing,
verified engine integration, consent UI and secure Android key custody
remain gates. Do not distribute or submit this development APK to Play.
