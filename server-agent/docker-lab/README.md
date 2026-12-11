# WireGuard container deployment laboratory

Required CI builds an Ubuntu-based image with distribution-signed
WireGuard tools, iproute2 and ping. The official Ubuntu 24.04 image tag is
resolved to a digest before the build and the resulting image ID is
recorded. This is per-run reproducibility evidence, not a fully locked
release build: package versions and the resolved base digest may change
between runs. A reviewed immutable deployment bundle is still required.

Two containers are started on a new internal Docker network with fixed
documentation-range IPv4 addresses, no published ports, no host mounts,
no default routes, a read-only root filesystem, bounded resources, and
only NET_ADMIN/NET_RAW capabilities. The test generates ephemeral keys,
configures kernel WireGuard inside each container, checks traffic and
handshake counters, removes a peer, and requires tunnel traffic to stop
while the underlay remains available. Cleanup removes only resources
created by that run. It is not a public VPN service.

This test uses the preinstalled Docker engine on an ephemeral hosted
Linux runner. It does not install Docker on a clean VPS, connect over
SSH, install the WNT agent, persist node keys, or register catalog
endpoints. Those are subsequent integration gates. No AmneziaWG or
other protocol images have been built or verified by this test.
