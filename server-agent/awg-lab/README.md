# AmneziaWG userspace traffic laboratory

The pinned Amnezia client AWG Dockerfile uses amneziavpn/amneziawg-go:latest.
Rather than execute an unpinned image, this independent laboratory builds
the official userspace engine and command-line tools at explicit source
commits:

- https://github.com/amnezia-vpn/amneziawg-go/tree/1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11
- https://github.com/amnezia-vpn/amneziawg-tools/tree/ee0f0a9aa34ff0a0da4b3433b9512781cfe02843

These are inspected development revisions, not a confirmed stable or
Amnezia-release-matched pair. Compatibility is determined by the mandatory
traffic gate, not inferred from repository names. CI verifies checkout IDs,
uses Go 1.25.x with checked-in module checksums and read-only module mode,
builds the actual C tools and records compiler version and binary hashes.
The compiler patch and runner packages are not reproducibly pinned; binary
hashes are per-run provenance, not published release identities.

The privileged test is confined to disposable hosted Linux CI network and
private mount namespaces with a temporary /run filesystem. Two actual
userspace processes create TUN interfaces on separate isolated networks
connected only by a veth pair. Only reserved documentation addresses are
used. No default route, real VPS, host AWG socket, installed AWG kernel
module, permanent network configuration or existing peer is used. It
generates ephemeral keys, checks that fixed non-default laboratory AWG
parameters are applied, exercises bidirectional ping, expected peer
handshakes and traffic counters, removes one lab peer and requires tunnel
failure while the underlying link remains healthy. Flood/cookie protection
is not disabled. Configuration and key material are not printed.

This test is not a production installer, a claim of censorship resistance,
or a benchmark. It does not cover legacy AWG, the kernel implementation,
all newer protocol options, Windows/Android integration, DNS, IPv6,
kill switch, container packaging or persistent peer reconciliation.
A passing CI run is required before claiming traffic works with this pair.
