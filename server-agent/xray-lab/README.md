# Xray configuration laboratory

The pinned Amnezia source (83932d654fab005ced49f0b5e75ee6404b15f6a1)
uses Xray v26.10.31 in client/server_scripts/xray/Dockerfile. The lab pins
the upstream Linux amd64 release archive, its exact byte length and SHA-256
from the official GitHub release asset metadata. Upstream source tag
v26.10.31 resolves to a4a3dff5b20c2faae567b742c172c7b95e75c083.
The digest is a reviewed archive identity, not an independent publisher
signature or reproducible-build attestation. Only the expected ELF binary
is extracted; no archive-provided scripts or data files are executed.

CI validates the actual binary version, generates disposable REALITY
X25519 material and checks server/client configurations using Xray run
-test in an unprivileged, isolated Linux network namespace with only
loopback and no default routes. No real VPS or public cover site is
contacted. Server configs have a blackhole outbound; no proxy starts.
Positive cases: RAW/REALITY/Vision, XHTTP/REALITY with empty flow,
gRPC/REALITY with empty flow. Negative cases: WebSocket/REALITY and
legacy security=xtls. These are configuration acceptance tests, not
evidence of a successful protocol handshake or encrypted data path.
The pinned upstream source supports REALITY on RAW, XHTTP and gRPC;
gRPC and WebSocket transport are deprecated in that version. Do not
interpret an accepted configuration as a released deployment profile.

Next gates: actual local REALITY handshake and controlled data exchange,
wrong-identity rejection, reviewed container image and immutable
deployment bundle, installation/rollback, client engine integration,
real traffic and leak tests. No production service or automatic
installer changes are included.

References:
- https://github.com/amnezia-vpn/amnezia-client/blob/83932d654fab005ced49f0b5e75ee6404b15f6a1/client/server_scripts/xray/Dockerfile
- https://github.com/XTLS/Xray-core/releases/tag/v26.10.31
- https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.10.31
- https://github.com/XTLS/Xray-core/blob/a4a3dff5b20c2faae567b742c172c7b95e75c083/infra/conf/transport_internet.go


## Actual local RAW / REALITY / Vision traffic laboratory

The second mandatory CI gate uses the same verified executable in a
separate isolated network namespace with only loopback enabled, no default
route and no process running as root after namespace setup. It generates
ephemeral REALITY keys, a disposable TLS 1.3 cover fixture certificate
for wnt-lab.invalid, and a per-run VLESS UUID. Both Xray instances and
the two controlled destination listeners bind only to loopback.
The server has a default blackhole outbound with exactly one permitted
TCP destination: the local HTTP data sink. The local SOCKS5 client
sends an HTTP request with a fresh nonce and checks the exact response
body. The sink independently counts arrivals. Wrong VLESS UUID and
wrong REALITY public key must not deliver the request or protected body;
process failure is not accepted as authentication rejection.
All processes and temporary configurations are scoped to this lab.

This tests a local proxy data path, not OS-level VPN routing, UDP,
public-site camouflage, performance under network filtering, or
Windows/Android engine integration. It does not configure or install
anything on a real VPS. The cover fixture is local and is not a
production certificate or a recommended external target. Successful
traffic must be confirmed by CI before claiming this gate has passed.


## Minimal Docker image lifecycle laboratory

A separate mandatory CI workflow builds a scratch image from only the
verified Linux amd64 executable and Dockerfile, with no build-time network,
shell, package manager or embedded configuration. The executable is read-only
and runs as UID/GID 65532. Every laboratory container uses network none,
read-only root filesystem, all capabilities dropped, no-new-privileges,
no restart policy, a 256 MiB memory limit and a 64 PID limit. No host ports,
Docker socket, privileged mode or host filesystem directory mounts are used.
Only one disposable configuration file is mounted read-only where needed.
The containing temporary directory is private; its lab-only file is readable
by the unprivileged container. Generated keys and configuration output are
not printed or stored in an image layer; Docker logging is disabled.

CI verifies the image and runtime settings, runs the actual version and
X25519 commands in the container, accepts a valid RAW/REALITY/Vision server
configuration and rejects malformed JSON. It then starts the server with a
blackhole outbound, checks the actual isolated namespace and loopback TCP
listener, stops and starts the same container and verifies readiness again.
Cleanup targets only the containers and image tag created by this invocation.
The image ID and executable SHA-256 are recorded for this run, not published
as release artifacts.

This is a lifecycle and isolation test, not a production container or proof
of REALITY traffic inside Docker. The earlier namespace traffic test remains
mandatory and separate. The scratch image has no CA bundle or geo datasets;
production use requires reviewed assets and a distribution/licensing review.
Container traffic, host network policy, secret persistence, update/rollback,
immutable release bundle and VPS deployment remain open. No real VPS is
modified and no public proxy or image is published.


## Containerized REALITY/Vision traffic

The Docker workflow additionally runs the existing authenticated traffic
scenario using two separate nonroot Xray containers for the server and
client. An anchor container owns a network-none namespace, shared only
by the test containers and host-side fixture harness. This is a shared
loopback namespace, not a test of separate container bridge networks.
The actual client and server processes run in distinct containers with
read-only root filesystems, all capabilities dropped, no-new-privileges,
resource limits and individual read-only disposable configuration mounts.
No ports are published and no Docker socket or harness is mounted in a
container. The host-side harness retains the CI runner's existing Docker
permissions solely to manage the lab objects; it joins only the anchor's
network namespace and verifies isolation before starting the scenario.

The established local TLS 1.3 cover and HTTP sink fixtures verify exact
response contents and independent sink arrivals for valid credentials,
wrong VLESS UUID, wrong REALITY public key and valid credentials after
the negative attempts. Cleanup identifies only this run's randomly
labelled containers and exact local image. No external targets, real
VPS, production configuration or published image are involved.

Passing this gate would establish actual containerized local proxy
traffic, not production routing, separate container network performance,
UDP, TUN, DNS/IPv6 leak protection or automatic installation.
