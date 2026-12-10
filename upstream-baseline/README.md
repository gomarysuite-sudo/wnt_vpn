# Pinned upstream Amnezia baseline

This inventory is tied to commit 83932d654fab005ced49f0b5e75ee6404b15f6a1.
The source declares version 5.1.1.11, CMake >= 3.25, Qt 6 and Conan.
The manifest records the four direct git submodules and direct Conan
requirements actually declared at this revision.

The public-source CI gate fetches the exact commit and recursive
submodules without private upstream credentials, verifies their pins,
and parses the declared package inventory without executing Conan code.
It is intentionally separate from Android and control-plane CI.

## Integration blockers

- Windows: the upstream desktop client also builds a privileged service.
  The Conan recipe declares awg-windows, wintun, tap-windows6,
  win-split-tunnel, Xray bindings, tun2socks, OpenVPN and rules data.
- Android: the upstream recipe declares awg-android, amnezia-libxray
  and openvpn-pt-android. These are not integrated into our separate
  native Kotlin development app yet.
- Both platforms depend on libagw and other packages from the declared
  Conan dependency graph. Public source retrieval alone does not establish
  availability of their recipes, binary packages, transitive licenses,
  reproducible toolchains or compatibility.
- The upstream IPC interface exposes privileged route, DNS, driver and
  Kill Switch methods. Do not expose this interface directly to a regular
  WNT account or carry upstream SSH provisioning into WNT User.

## Next gates

Review public recipes, dependency provenance and licensing; test anonymous
package availability with an isolated Conan home; reproduce a pinned
upstream build without production endpoint or signing credentials.
Then expose only reviewed engine lifecycle operations to the separate
User client. Require actual tunnel traffic, DNS/IPv6 and Kill Switch tests
before enabling connect or producing installers. No production binary,
service, tunnel or upstream build is supplied by this inventory.
